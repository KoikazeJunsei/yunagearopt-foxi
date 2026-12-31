--[[
YunaGearOpt - read-only XITrove (XIForever local warehouse) snapshot reader.

This talks only to the local XIForever MariaDB on this PC (the database named by
server\settings\network.lua, whose host must be 127.0.0.1 or localhost), and only
runs SELECTs. It never writes to the database and never exposes credentials:
the login is written to a private --defaults-extra-file beside the addon, used by
mariadb\bin\mysql.exe, and deleted as soon as the query finishes. The call is
started hidden on a helper thread (CreateProcessA runs off the game thread) and
polled each frame by M.tick, so the game never waits on MySQL.

Pattern adapted from XIHQ's lib/foreverdb.lua + lib/offthread.lua.
--]]

local M = {};

M.TIMEOUT = 15;
M.jobs = {};
M.NOT_STARTED = -2;

-- ---------------------------------------------------------------- seams (tests)
M.root = function () return AshitaCore:GetInstallPath(); end
M.read = function (path)
    local f = io.open(path, 'rb');
    if not f then return nil; end
    local t = f:read('*a');
    f:close();
    return t;
end
M.write = function (path, text)
    local f = io.open(path, 'wb');
    if not f then return false; end
    f:write(text);
    f:close();
    return true;
end
M.delete = function (path) os.remove(path); end
M.exists = function (path)
    local f = io.open(path, 'rb');
    if not f then return false; end
    f:close();
    return true;
end
M.shell = function () return os.getenv('ComSpec') or 'C:\\Windows\\System32\\cmd.exe'; end
M.now = function () return os.clock(); end

local function workdir()
    local p = (type(addon) == 'table' and addon.path) or '';
    if p == '' then p = tostring(M.root() or '') .. 'addons\\yunagearopt\\'; end
    return (p:gsub('/+', '\\'):gsub('[\\]+$', '')) .. '\\';
end

---Forever's folder (the parent of VanaCore's folder, where server\ and mariadb\ live), with trailing backslash.
function M.home()
    local r = tostring(M.root() or ''):gsub('[\\/]+$', '');
    local up = r:match('^(.*)[\\/][^\\/]+$');
    return up and (up .. '\\') or nil;
end

---The world's database login from server\settings\network.lua: { host, port, user, password, db }, or nil.
function M.login()
    local home = M.home();
    if not home then return nil; end
    local text = M.read(home .. 'server\\settings\\network.lua');
    if not text then return nil; end
    local function str(k)
        return text:match(k .. "%s*=%s*'([^'\r\n]*)'") or text:match(k .. '%s*=%s*"([^"\r\n]*)"');
    end
    local l = { host = str('SQL_HOST'), port = tonumber(text:match('SQL_PORT%s*=%s*(%d+)')),
        user = str('SQL_LOGIN'), password = str('SQL_PASSWORD'), db = str('SQL_DATABASE') };
    if not (l.host and l.port and l.user and l.password and l.db) then return nil; end
    return l;
end

function M.mysql()
    local home = M.home();
    return home and (home .. 'mariadb\\bin\\mysql.exe') or nil;
end

M.LOCAL = { ['127.0.0.1'] = true, localhost = true };

---Whether YGO may read the local warehouse: VanaCore, the world's mysql.exe, and a loopback login.
function M.available()
    if rawget(_G, 'vana') == nil then return false; end
    local exe = M.mysql();
    if not exe or not M.exists(exe) then return false; end
    local l = M.login();
    return l ~= nil and M.LOCAL[l.host] == true and l.db:match('^[%w_]+$') ~= nil;
end

-- ---------------------------------------------------------------- off-thread Windows call
-- Copied in spirit from XIHQ's lib/offthread.lua: CreateProcessA runs on a thread of its own so an
-- antivirus check on mysql.exe can never freeze the game. No Lua runs on that thread.
local ffi;
local function cdefs()
    if ffi then return ffi; end
    local ok, f = pcall(require, 'ffi');
    if not ok or type(f) ~= 'table' then return nil; end
    ffi = f;
    for _, d in ipairs({
        'void* ygo_tv_LoadLibraryA(const char* name) __asm__("LoadLibraryA");',
        'void* ygo_tv_GetProcAddress(void* module, const char* name) __asm__("GetProcAddress");',
        'void* ygo_tv_VirtualAlloc(void* at, size_t n, uint32_t type, uint32_t protect) __asm__("VirtualAlloc");',
        'void* ygo_tv_CreateThread(void* attrs, size_t stack, void* start, void* param, uint32_t flags, uint32_t* id) __asm__("CreateThread");',
        'uint32_t ygo_tv_WaitForSingleObject(void* h, uint32_t ms) __asm__("WaitForSingleObject");',
        'int ygo_tv_CloseHandle(void* h) __asm__("CloseHandle");',
        'void* ygo_tv_GetProcessHeap(void) __asm__("GetProcessHeap");',
        'void* ygo_tv_HeapAlloc(void* heap, uint32_t flags, size_t n) __asm__("HeapAlloc");',
        'int ygo_tv_HeapFree(void* heap, uint32_t flags, void* p) __asm__("HeapFree");',
        [[typedef struct { uint32_t cb; char* r1; char* desktop; char* title; uint32_t x, y, w, h, cx, cy, fill, flags;
            uint16_t show, r2; void* r3; void* hin; void* hout; void* herr; } ygo_tv_SI;]],
        'typedef struct { void* process; void* thread; uint32_t pid; uint32_t tid; } ygo_tv_PI;',
        'uint32_t ygo_tv_WaitProcess(void* h, uint32_t ms) __asm__("WaitForSingleObject");',
        'int ygo_tv_GetExitCodeProcess(void* h, uint32_t* code) __asm__("GetExitCodeProcess");',
        'int ygo_tv_TerminateProcess(void* h, uint32_t code) __asm__("TerminateProcess");',
    }) do pcall(ffi.cdef, d); end
    return ffi;
end

-- x86 helper: calls a Windows function with up to ten 32-bit arguments from a block, stores result
-- and GetLastError, then exits. Block: +0 fn, +4 argc, +8.. args, +48 result, +52 GetLastError, +56 error.
local CODE = string.char(
    0x56, 0x8B, 0x74, 0x24, 0x08,
    0x8B, 0x46, 0x3C, 0x85, 0xC0, 0x74, 0x06, 0x6A, 0x06, 0x6A, 0x00, 0xFF, 0xD0,
    0x8B, 0x4E, 0x04, 0xE3, 0x07, 0xFF, 0x74, 0x8E, 0x04, 0x49, 0x75, 0xF9, 0xFF, 0x16, 0x89, 0x46, 0x30,
    0xFF, 0x56, 0x34, 0x89, 0x46, 0x38,
    0x83, 0x7E, 0x40, 0x00, 0x74, 0x03, 0xFF, 0x56, 0x40,
    0x8B, 0x46, 0x30, 0x5E, 0xC2, 0x04, 0x00);
local BLOCK = 72;
local code;

local function u32(v)
    if v == nil or v == false then return 0; end
    if type(v) == 'number' then return v % 0x100000000; end
    return tonumber(ffi.cast('uint32_t', ffi.cast('uintptr_t', v)));
end

local function sys()
    local f = cdefs();
    if not f then return nil; end
    local C = f.C;
    return {
        is32 = function () return f.abi('32bit'); end,
        alloc = function (n) local p = C.ygo_tv_HeapAlloc(C.ygo_tv_GetProcessHeap(), 0x8, n); return p ~= nil and p or nil; end,
        free = function (p) C.ygo_tv_HeapFree(C.ygo_tv_GetProcessHeap(), 0, p); end,
        proc = function (dll, name)
            local mod = C.ygo_tv_LoadLibraryA(dll);
            if mod == nil then return nil; end
            local fn = C.ygo_tv_GetProcAddress(mod, name);
            return fn ~= nil and fn or nil;
        end,
        code = function ()
            if code then return code; end
            local p = C.ygo_tv_VirtualAlloc(nil, 4096, 0x3000, 0x40);
            if p == nil then return nil; end
            ffi.copy(p, CODE, #CODE);
            code = p;
            return p;
        end,
        thread = function (start, param)
            local t = C.ygo_tv_CreateThread(nil, 0, start, param, 0, nil);
            return t ~= nil and t or nil;
        end,
        ended = function (t) return C.ygo_tv_WaitForSingleObject(t, 0) == 0; end,
        close = function (t) C.ygo_tv_CloseHandle(t); end,
    };
end

local function ot_new() return { mem = {} }; end
local function ot_mem(job, n)
    local p = sys().alloc(n);
    if p then job.mem[#job.mem + 1] = p; end
    return p;
end
local function ot_str(job, s)
    s = tostring(s);
    local p = ot_mem(job, #s + 1);
    if p then ffi.copy(p, s, #s); end
    return p;
end
local function ot_go(job, dll, name, args)
    local S = sys();
    if not S then return false, 'no ffi'; end
    if not S.is32() then return false, 'not a 32-bit process'; end
    if #args > 10 then return false, 'too many arguments'; end
    local fn = S.proc(dll, name);
    if not fn then return false, name .. ' not found'; end
    local gle = S.proc('kernel32.dll', 'GetLastError');
    local start = S.code();
    local b = ot_mem(job, BLOCK);
    if not start or not b or not gle then return false, 'out of memory'; end
    local w = ffi.cast('uint32_t*', b);
    w[0], w[1] = u32(fn), #args;
    for i = 1, 10 do
        local a = args[i];
        if a ~= nil and type(a) ~= 'number' and type(a) ~= 'boolean' and type(a) ~= 'cdata' then
            return false, 'argument ' .. i .. ' is a ' .. type(a);
        end
        if i <= #args then w[1 + i] = u32(a); end
    end
    w[13] = u32(gle);
    local t = S.thread(start, b);
    if not t then return false, 'could not start a thread'; end
    job.block, job.thread = w, t;
    return true;
end
local function ot_result(job)
    if job.done then return job.result, job.err; end
    if not job.thread then return nil; end
    local S = sys();
    if not S or not S.ended(job.thread) then return nil; end
    S.close(job.thread);
    job.thread, job.done = nil, true;
    job.result, job.err = tonumber(job.block[12]), tonumber(job.block[14]);
    return job.result, job.err;
end
local function ot_free(job)
    local S = sys();
    if not S then return; end
    if job.thread and not ot_result(job) then
        S.close(job.thread);
        job.thread = nil;
        job.mem = {};
        return;
    end
    for _, p in ipairs(job.mem) do S.free(p); end
    job.mem, job.block = {}, nil;
end

---Starts program with args hidden, without waiting; returns handle for M.poll or nil, why.
function M.spawn(program, args)
    local S = sys();
    if not S then return nil, 'ffi unavailable'; end
    local parts = { '"' .. program .. '"' };
    if type(args) == 'string' then parts[2] = args; else
        for _, a in ipairs(args) do parts[#parts + 1] = '"' .. tostring(a) .. '"'; end
    end
    local job = ot_new();
    local app, line = ot_str(job, program), ot_str(job, table.concat(parts, ' '));
    local si, pi = ot_mem(job, ffi.sizeof('ygo_tv_SI')), ot_mem(job, ffi.sizeof('ygo_tv_PI'));
    if not app or not line or not si or not pi then ot_free(job); return nil, 'out of memory'; end
    si, pi = ffi.cast('ygo_tv_SI*', si), ffi.cast('ygo_tv_PI*', pi);
    si.cb, si.flags, si.show = ffi.sizeof('ygo_tv_SI'), 1, 0;   -- STARTF_USESHOWWINDOW, SW_HIDE
    local ok, why = ot_go(job, 'kernel32.dll', 'CreateProcessA',
        { app, line, 0, 0, 0, 0x08000000, 0, 0, si, pi });       -- CREATE_NO_WINDOW
    if not ok then ot_free(job); return nil, why; end
    return { job = job, pi = pi };
end

---True while Windows is still starting it.
function M.starting(h) return type(h) == 'table' and h.job ~= nil; end

---nil while it starts or runs, else its exit code (M.NOT_STARTED: never started).
function M.poll(h)
    local S = sys();
    if not S then return M.NOT_STARTED; end
    if h.job then
        local r, err = ot_result(h.job);
        if r == nil then return nil; end
        if r ~= 0 then
            h.proc = h.pi.process;
            ffi.C.ygo_tv_CloseHandle(h.pi.thread);
            if h.killed then ffi.C.ygo_tv_TerminateProcess(h.proc, 1); end
        else
            h.err = err;
        end
        ot_free(h.job);
        h.job, h.pi = nil, nil;
    end
    if not h.proc then return M.NOT_STARTED; end
    if ffi.C.ygo_tv_WaitProcess(h.proc, 0) ~= 0 then return nil; end
    local code_ = ffi.new('uint32_t[1]');
    ffi.C.ygo_tv_GetExitCodeProcess(h.proc, code_);
    return tonumber(code_[0]);
end

---Stops it (still starting: once it has started).
function M.kill(h)
    if h.job then h.killed = true; return; end
    if h.proc and ffi then ffi.C.ygo_tv_TerminateProcess(h.proc, 1); end
end

---Lets go of it (still starting: left to finish by itself).
function M.close(h)
    if h.job then ot_free(h.job); h.job, h.pi = nil, nil; return; end
    if h.proc and ffi then ffi.C.ygo_tv_CloseHandle(h.proc); h.proc = nil; end
end

-- ---------------------------------------------------------------- queries

local function start(sql, done, rows)
    if not M.available() then return false, 'local XIForever database not available'; end
    if sql:find('"', 1, true) or sql:find('[\r\n]') or (rows and sql:find('%', 1, true)) then
        return false, 'bad query';
    end
    local l = M.login();
    if not l then return false, 'no database login'; end
    local base = workdir() .. 'trove-' .. tostring(#M.jobs + 1) .. '-' .. tostring(math.floor(M.now() * 1000))
        .. '-' .. tostring(os.time());
    local cnf, out = base .. '.cnf', rows and (base .. '.out') or nil;
    local body = ('[client]\nhost=%s\nport=%d\nconnect-timeout=5\nuser=%s\npassword=%s\n')
        :format(l.host, l.port, l.user, l.password);
    if not M.write(cnf, body) then return false, "can't write its private login file"; end
    local h, why;
    if rows then
        h, why = M.spawn(M.shell(), ('/d /s /c ""%s" "--defaults-extra-file=%s" -N -B -D %s -e "%s" > "%s""')
            :format(M.mysql(), cnf, l.db, sql, out));
    else
        h, why = M.spawn(M.mysql(), { '--defaults-extra-file=' .. cnf, '-D', l.db, '-e', sql });
    end
    if not h then M.delete(cnf); return false, why; end
    M.jobs[#M.jobs + 1] = { h = h, cnf = cnf, out = out, done = done, at = M.now() };
    return true;
end

---Runs sql (single quotes only, no double ones); done(ok) once it's done. False and why when it can't start.
function M.run(sql, done) return start(sql, done, false); end

---Runs a SELECT (as M.run; no %); done(rows): { { column text, ... } }, or nil when it failed.
function M.query(sql, done) return start(sql, done, true); end

---Tab-separated lines as rows.
function M.rows(text)
    local out = {};
    for line in tostring(text or ''):gmatch('[^\r\n]+') do
        local r = {};
        for v in (line .. '\t'):gmatch('([^\t]*)\t') do r[#r + 1] = v; end
        out[#out + 1] = r;
    end
    return out;
end

---Each frame: finish queries, delete their private login files, report results.
function M.tick()
    for i = #M.jobs, 1, -1 do
        local j = M.jobs[i];
        local rc = M.poll(j.h);
        local late = rc == nil and M.now() - j.at > M.TIMEOUT;
        if rc ~= nil or late then
            if late then pcall(M.kill, j.h); end
            pcall(M.close, j.h);
            M.delete(j.cnf);
            table.remove(M.jobs, i);
            if j.out then
                local text = rc == 0 and M.read(j.out) or nil;
                M.delete(j.out);
                if j.done then pcall(j.done, text and M.rows(text) or nil); end
            elseif j.done then pcall(j.done, rc == 0); end
        end
    end
end

---Clean up any query still running (addon unload).
function M.shutdown()
    for i = #M.jobs, 1, -1 do
        local j = M.jobs[i];
        pcall(M.kill, j.h);
        pcall(M.close, j.h);
        M.delete(j.cnf);
        if j.out then M.delete(j.out); end
    end
    M.jobs = {};
end

return M;
