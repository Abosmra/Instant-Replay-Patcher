/*
 * main.cpp — Instant Replay Patcher
 *
 * Runs with Administrator privileges (required for process injection).
 *
 * Arguments:
 *   (none)        show interactive control dialog
 *   --silent      inject silently on login (registered via Scheduled Task)
 */

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include "patcher.h"

static constexpr DWORD kCmdTimeoutMs = 15'000;
static constexpr DWORD kInjectTimeoutMs = 5'000;
static constexpr DWORD kPollIntervalMs = 2'000;
static constexpr DWORD kStartupDelayMs = 3'000;
static constexpr int kPollAttempts = 150;

/* -----------------------------------------------------------------------
 * Task Scheduler helpers
 * --------------------------------------------------------------------- */
static int RunCommand(const wchar_t *cmd)
{
  wchar_t buf[2048];
  wcsncpy_s(buf, cmd, _TRUNCATE);
  STARTUPINFOW si = {sizeof(si)};
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  PROCESS_INFORMATION pi = {};
  if (!CreateProcessW(nullptr, buf, nullptr, nullptr, FALSE,
                      CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
    return -1;
  WaitForSingleObject(pi.hProcess, kCmdTimeoutMs);
  DWORD code = 1;
  GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);
  return static_cast<int>(code);
}

bool IsInstalled()
{
  wchar_t winDir[MAX_PATH] = {};
  if (!GetSystemWindowsDirectoryW(winDir, MAX_PATH))
    return false;
  wchar_t taskPath[MAX_PATH] = {};
  swprintf_s(taskPath, L"%s\\System32\\Tasks\\InstantReplayPatcher", winDir);
  return GetFileAttributesW(taskPath) != INVALID_FILE_ATTRIBUTES;
}

bool DoInstallRunKey()
{
  wchar_t exe[MAX_PATH];
  GetModuleFileNameW(nullptr, exe, MAX_PATH);
  wchar_t user[256];
  DWORD n = 256;
  GetUserNameW(user, &n);
  wchar_t cmd[2048];
  swprintf_s(cmd,
             L"schtasks /Create /F /RU \"%s\" /RL HIGHEST /SC ONLOGON "
             L"/TN \"InstantReplayPatcher\" "
             L"/TR \"\\\"%s\\\" --silent\"",
             user, exe);
  return RunCommand(cmd) == 0;
}

bool DoUninstallRunKey()
{
  return RunCommand(L"schtasks /Delete /F /TN \"InstantReplayPatcher\"") == 0;
}

/* -----------------------------------------------------------------------
 * Extract hook.dll from resource to %TEMP%\ir_hook.dll
 * --------------------------------------------------------------------- */
static void CleanupStaleHookDlls(const wchar_t *tmpDir)
{
  wchar_t pattern[MAX_PATH];
  swprintf_s(pattern, L"%sir_hook_*.dll", tmpDir);
  WIN32_FIND_DATAW fd;
  HANDLE hFind = FindFirstFileW(pattern, &fd);
  if (hFind == INVALID_HANDLE_VALUE)
    return;
  do
  {
    wchar_t oldPath[MAX_PATH];
    swprintf_s(oldPath, L"%s%s", tmpDir, fd.cFileName);
    DeleteFileW(oldPath); // Fails harmlessly if locked by a running process
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
}

std::wstring ExtractDll()
{
  HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_HOOK_DLL), reinterpret_cast<LPCWSTR>(RT_RCDATA));
  if (!hRes)
    return L"";
  HGLOBAL hGlob = LoadResource(nullptr, hRes);
  if (!hGlob)
    return L"";
  void *data = LockResource(hGlob);
  DWORD size = SizeofResource(nullptr, hRes);
  if (!data || !size)
    return L"";

  wchar_t tmp[MAX_PATH], path[MAX_PATH];
  GetTempPathW(MAX_PATH, tmp);
  CleanupStaleHookDlls(tmp);

  swprintf_s(path, L"%sir_hook.dll", tmp);
  DeleteFileW(path);

  HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, nullptr,
                          CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hf == INVALID_HANDLE_VALUE)
  {
    // If standard path is locked, fallback to PID-specific unique name
    swprintf_s(path, L"%sir_hook_%lu.dll", tmp, GetCurrentProcessId());
    hf = CreateFileW(path, GENERIC_WRITE, 0, nullptr,
                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE)
      return L"";
  }

  DWORD written = 0;
  WriteFile(hf, data, size, &written, nullptr);
  CloseHandle(hf);
  if (written != size)
  {
    DeleteFileW(path);
    return L"";
  }
  return path;
}

/* -----------------------------------------------------------------------
 * Process helpers
 * --------------------------------------------------------------------- */
typedef LONG(WINAPI *NtQIP_t)(HANDLE, UINT, PVOID, ULONG, PULONG);

struct NtUnicodeString
{
  USHORT Length;
  USHORT MaximumLength;
  PWSTR Buffer;
};

static std::wstring GetProcCmdLine(DWORD pid)
{
  static const auto fn = reinterpret_cast<NtQIP_t>(
      GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
  if (!fn)
    return L"";

  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h)
    return L"";

  // ProcessCommandLineInformation (60) — available on Windows 8.1+, no PEB walking required
  constexpr UINT kProcessCommandLineInformation = 60;
  ULONG needed = 0;
  fn(h, kProcessCommandLineInformation, nullptr, 0, &needed);

  std::wstring result;
  if (needed >= sizeof(NtUnicodeString) && needed <= 65536)
  {
    std::vector<BYTE> buf(needed);
    if (fn(h, kProcessCommandLineInformation, buf.data(), needed, &needed) == 0)
    {
      const auto *us = reinterpret_cast<const NtUnicodeString *>(buf.data());
      if (us->Buffer && us->Length > 0 && (us->Length % sizeof(wchar_t)) == 0)
      {
        const auto *bufStart = buf.data();
        const auto *bufEnd = buf.data() + buf.size();
        const auto *strStart = reinterpret_cast<const BYTE *>(us->Buffer);
        if (strStart >= bufStart && strStart + us->Length <= bufEnd)
          result.assign(us->Buffer, us->Length / sizeof(wchar_t));
      }
    }
  }

  CloseHandle(h);
  return result;
}

template <typename Pred>
static bool FindModuleInProcess(DWORD pid, Pred pred,
                                HMODULE *outMod = nullptr,
                                wchar_t *outPath = nullptr,
                                size_t outPathCount = 0)
{
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
  if (snap == INVALID_HANDLE_VALUE)
    return false;
  MODULEENTRY32W me = {sizeof(me)};
  bool found = false;
  if (Module32FirstW(snap, &me))
  {
    do
    {
      if (pred(me.szModule))
      {
        if (outMod)
          *outMod = me.hModule;
        if (outPath && outPathCount > 0)
          wcsncpy_s(outPath, outPathCount, me.szExePath, _TRUNCATE);
        found = true;
        break;
      }
    } while (Module32NextW(snap, &me));
  }
  CloseHandle(snap);
  return found;
}

static bool IsHookModuleName(const wchar_t *name)
{
  return _wcsnicmp(name, L"ir_hook", 7) == 0 || _wcsicmp(name, L"hook.dll") == 0;
}

static bool IsShadowPlayModuleName(const wchar_t *name)
{
  return _wcsicmp(name, L"_nvspcaps64.dll") == 0 ||
         _wcsicmp(name, L"capcore64.dll") == 0 ||
         _wcsicmp(name, L"nvfp64.dll") == 0;
}

DWORD FindNvContainer(bool *anyRunning)
{
  if (anyRunning)
    *anyRunning = false;

  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE)
    return 0;

  PROCESSENTRY32W pe = {sizeof(pe)};
  DWORD fallbackPid = 0;
  DWORD matchedPid = 0;

  if (Process32FirstW(snap, &pe))
  {
    do
    {
      if (_wcsicmp(pe.szExeFile, L"nvcontainer.exe") == 0)
      {
        if (anyRunning)
          *anyRunning = true;

        // 1. Primary check: command line contains SPUser
        std::wstring cmd = GetProcCmdLine(pe.th32ProcessID);
        if (!cmd.empty() && cmd.find(L"SPUser") != std::wstring::npos)
        {
          matchedPid = pe.th32ProcessID;
          break;
        }

        // 2. Secondary check: ShadowPlay capture modules loaded
        if (!fallbackPid && FindModuleInProcess(pe.th32ProcessID, IsShadowPlayModuleName))
        {
          fallbackPid = pe.th32ProcessID;
        }
      }
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);

  return matchedPid ? matchedPid : fallbackPid;
}

static DWORD WaitForNvContainer()
{
  for (int i = 0; i < kPollAttempts; ++i)
  {
    DWORD pid = FindNvContainer();
    if (pid)
      return pid;
    Sleep(kPollIntervalMs);
  }
  return 0;
}

bool IsPatchInMemory()
{
  DWORD pid = FindNvContainer();
  if (!pid)
    return false;
  return FindModuleInProcess(pid, IsHookModuleName);
}

/* -----------------------------------------------------------------------
 * Inject / Eject
 * --------------------------------------------------------------------- */
bool DoInject(DWORD pid, const wchar_t *dll)
{
  HANDLE hp = OpenProcess(
      PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
          PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
      FALSE, pid);
  if (!hp)
    return false;

  size_t bytes = (wcslen(dll) + 1) * sizeof(wchar_t);
  void *remote = VirtualAllocEx(hp, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!remote)
  {
    CloseHandle(hp);
    return false;
  }

  if (!WriteProcessMemory(hp, remote, dll, bytes, nullptr))
  {
    VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    CloseHandle(hp);
    return false;
  }

  auto fn = reinterpret_cast<LPTHREAD_START_ROUTINE>(
      GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
  if (!fn)
  {
    VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    CloseHandle(hp);
    return false;
  }

  HANDLE ht = CreateRemoteThread(hp, nullptr, 0, fn, remote, 0, nullptr);
  if (!ht)
  {
    VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    CloseHandle(hp);
    return false;
  }

  DWORD waitRes = WaitForSingleObject(ht, kInjectTimeoutMs);
  CloseHandle(ht);

  // Only free the remote path buffer if the thread actually finished;
  // freeing after a timeout would cause LoadLibraryW to dereference freed memory.
  if (waitRes == WAIT_OBJECT_0)
    VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
  CloseHandle(hp);

  if (waitRes != WAIT_OBJECT_0)
    return false;

  // Do not check 32-bit GetExitCodeThread(ht) — 64-bit HMODULEs can have low 32 bits == 0.
  return IsPatchInMemory();
}

bool DoEject(DWORD pid)
{
  HMODULE hMod = nullptr;
  wchar_t loadedDllPath[MAX_PATH] = {};
  if (!FindModuleInProcess(pid, IsHookModuleName, &hMod, loadedDllPath, _countof(loadedDllPath)) || !hMod)
    return false;

  HANDLE hp = OpenProcess(
      PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION,
      FALSE, pid);
  if (!hp)
    return false;

  auto fn = reinterpret_cast<LPTHREAD_START_ROUTINE>(
      GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary"));
  if (!fn)
  {
    CloseHandle(hp);
    return false;
  }

  HANDLE ht = CreateRemoteThread(hp, nullptr, 0, fn, hMod, 0, nullptr);
  if (!ht)
  {
    CloseHandle(hp);
    return false;
  }

  DWORD waitRes = WaitForSingleObject(ht, kInjectTimeoutMs);
  DWORD code = 0;
  if (waitRes == WAIT_OBJECT_0)
    GetExitCodeThread(ht, &code);
  CloseHandle(ht);
  CloseHandle(hp);

  for (int attempt = 0; attempt < 10; ++attempt)
  {
    if (!IsPatchInMemory())
      break;
    Sleep(50);
  }

  if (loadedDllPath[0])
    DeleteFileW(loadedDllPath);

  return waitRes == WAIT_OBJECT_0 && code != 0 && !IsPatchInMemory();
}

static void EnableDebugPriv()
{
  HANDLE ht;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &ht))
    return;
  TOKEN_PRIVILEGES tp = {};
  LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid);
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  AdjustTokenPrivileges(ht, FALSE, &tp, sizeof(tp), nullptr, nullptr);
  CloseHandle(ht);
}

/* -----------------------------------------------------------------------
 * Silent mode — used by Task Scheduler on login (no UAC, no UI)
 * --------------------------------------------------------------------- */
static int RunSilent()
{
  EnableDebugPriv();
  DWORD pid = WaitForNvContainer();
  if (!pid)
    return 1;
  if (IsPatchInMemory())
    return 0;
  Sleep(kStartupDelayMs);
  if (IsPatchInMemory())
    return 0;
  std::wstring dll = ExtractDll();
  if (dll.empty())
    return 1;
  return DoInject(pid, dll.c_str()) ? 0 : 1;
}

/* -----------------------------------------------------------------------
 * wWinMain
 * --------------------------------------------------------------------- */
int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR lpCmd, int)
{
  if (lpCmd && wcsstr(lpCmd, L"--silent"))
    return RunSilent();

  HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"IRPatcher_Instance");
  if (GetLastError() == ERROR_ALREADY_EXISTS)
  {
    HWND existing = FindWindowW(L"IRPatcherWindow", nullptr);
    if (existing)
    {
      if (IsIconic(existing))
        ShowWindow(existing, SW_RESTORE);
      SetForegroundWindow(existing);
    }
    if (hMutex)
      CloseHandle(hMutex);
    return 0;
  }

  if (!IsUserAnAdmin())
  {
    MessageBoxW(nullptr,
                L"This application requires administrator privileges.\n"
                L"Right-click IRPatcher.exe and select \"Run as administrator\".",
                L"Administrator Required", MB_OK | MB_ICONERROR);
    if (hMutex)
      CloseHandle(hMutex);
    return 1;
  }

  EnableDebugPriv();
  ShowDialog();
  if (hMutex)
    CloseHandle(hMutex);
  return 0;
}
