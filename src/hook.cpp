/*
 * hook.cpp — Instant Replay anti-disable hook DLL
 *
 * Injected into nvcontainer.exe (SPUser instance).
 * Applies:
 *   1. Hooks GetWindowDisplayAffinity -> always WDA_NONE
 *   2. Hooks Module32First/Next (W & A) -> always FALSE (blocks Widevine detection)
 *   3. Hooks LoadLibraryExW -> patches nvd3dumx.dll on dynamic load
 *      (Windows routes LoadLibraryA/W and LoadLibraryExA through LoadLibraryExW)
 *   4. Byte-patches nvd3dumx.dll if already loaded (using fast PE executable section scan)
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <detours.h>
#include <stdio.h>

// Each patch can be switched off at build time (see IRP_PATCH_* options in CMakeLists.txt)
#ifndef IRP_PATCH_AFFINITY
#define IRP_PATCH_AFFINITY 1
#endif
#ifndef IRP_PATCH_MODULES
#define IRP_PATCH_MODULES 1
#endif
#ifndef IRP_PATCH_NVD3DUMX
#define IRP_PATCH_NVD3DUMX 1
#endif

static SRWLOCK g_logLock = SRWLOCK_INIT;
static SRWLOCK g_patchLock = SRWLOCK_INIT;
static volatile LONG g_activeHooks = 0;

struct HookCallGuard
{
  HookCallGuard() { InterlockedIncrement(&g_activeHooks); }
  ~HookCallGuard() { InterlockedDecrement(&g_activeHooks); }
};

static constexpr ULONGLONG kMaxLogBytes = 64 * 1024;

static void Log(const char *fmt, ...)
{
  AcquireSRWLockExclusive(&g_logLock);

  wchar_t tmp[MAX_PATH];
  GetTempPathW(MAX_PATH, tmp);
  wchar_t path[MAX_PATH];
  swprintf_s(path, L"%sir_hook_log.txt", tmp);

  // Rotate (truncate) when the log exceeds 64 KB so it never grows unboundedly
  const wchar_t *mode = L"a";
  WIN32_FILE_ATTRIBUTE_DATA attr = {};
  if (GetFileAttributesExW(path, GetFileExInfoStandard, &attr))
  {
    ULONGLONG size = (static_cast<ULONGLONG>(attr.nFileSizeHigh) << 32) | attr.nFileSizeLow;
    if (size > kMaxLogBytes)
      mode = L"w";
  }

  FILE *f = nullptr;
  _wfopen_s(&f, path, mode);
  if (f)
  {
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(f, "[%04d-%02d-%02d %02d:%02d:%02d.%03d] ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    va_list va;
    va_start(va, fmt);
    vfprintf(f, fmt, va);
    va_end(va);
    fclose(f);
  }

  ReleaseSRWLockExclusive(&g_logLock);
}

/* -----------------------------------------------------------------------
 * nvd3dumx.dll byte patches (Widevine L1 flag bypass)
 * --------------------------------------------------------------------- */
static const BYTE g_orig1[]  = {0x44, 0x8B, 0x82, 0x70, 0x01, 0x00, 0x00, 0x45, 0x85, 0xC0};
static const BYTE g_patch1[] = {0x45, 0x31, 0xC0, 0x90, 0x90, 0x90, 0x90, 0x45, 0x85, 0xC0};
static const BYTE g_orig2[]  = {0x8B, 0x88, 0x70, 0x01, 0x00, 0x00, 0x85, 0xC9};
static const BYTE g_patch2[] = {0x31, 0xC9, 0x90, 0x90, 0x90, 0x90, 0x85, 0xC9};

struct PatternDef
{
  const BYTE *orig;
  const BYTE *patch;
  size_t len;
};

static const PatternDef kPatterns[] = {
    {g_orig1, g_patch1, sizeof(g_orig1)},
    {g_orig2, g_patch2, sizeof(g_orig2)},
};

static BYTE *g_patchedAddrs[sizeof(kPatterns) / sizeof(kPatterns[0])] = {};

static bool WriteProtectedBytes(BYTE *addr, const BYTE *src, size_t len)
{
  DWORD oldProtect = 0;
  if (!VirtualProtect(addr, len, PAGE_EXECUTE_READWRITE, &oldProtect))
    return false;
  memcpy(addr, src, len);
  VirtualProtect(addr, len, oldProtect, &oldProtect);
  FlushInstructionCache(GetCurrentProcess(), addr, len);
  return true;
}

static bool GetModuleImageBounds(HMODULE hMod, BYTE **outBase, const IMAGE_NT_HEADERS **outNt)
{
  if (!hMod)
    return false;

  auto *modBase = reinterpret_cast<BYTE *>(reinterpret_cast<ULONG_PTR>(hMod) & ~3ULL);
  const auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(modBase);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    return false;

  const auto *nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(modBase + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE)
    return false;

  *outBase = modBase;
  *outNt = nt;
  return true;
}

static void PatchNvd3dumx(HMODULE hMod)
{
  AcquireSRWLockExclusive(&g_patchLock);

  BYTE *modBase = nullptr;
  const IMAGE_NT_HEADERS *nt = nullptr;
  if (!GetModuleImageBounds(hMod, &modBase, &nt))
  {
    Log("PatchNvd3dumx: Invalid PE headers\n");
    ReleaseSRWLockExclusive(&g_patchLock);
    return;
  }

  const auto *section = IMAGE_FIRST_SECTION(nt);
  constexpr size_t kCount = sizeof(kPatterns) / sizeof(kPatterns[0]);

  for (size_t i = 0; i < kCount; ++i)
  {
    const PatternDef &p = kPatterns[i];
    bool found = false;

    for (WORD s = 0; s < nt->FileHeader.NumberOfSections && !found; ++s)
    {
      if (!(section[s].Characteristics & IMAGE_SCN_MEM_EXECUTE))
        continue;

      BYTE *secBase = modBase + section[s].VirtualAddress;
      DWORD secSize = section[s].Misc.VirtualSize;
      if (secSize == 0)
        secSize = section[s].SizeOfRawData;

      for (DWORD j = 0; j + p.len <= secSize; ++j)
      {
        if (secBase[j] == p.orig[0] && memcmp(secBase + j, p.orig, p.len) == 0)
        {
          if (WriteProtectedBytes(secBase + j, p.patch, p.len))
          {
            g_patchedAddrs[i] = secBase + j;
            Log("  pattern %zu: PATCHED at RVA 0x%lx (section %.8s)\n",
                i, static_cast<DWORD>(section[s].VirtualAddress + j), section[s].Name);
          }
          else
          {
            Log("  pattern %zu: found at RVA 0x%lx but VirtualProtect failed (err: %lu)\n",
                i, static_cast<DWORD>(section[s].VirtualAddress + j), GetLastError());
          }
          found = true;
          break;
        }
        else if (secBase[j] == p.patch[0] && memcmp(secBase + j, p.patch, p.len) == 0)
        {
          g_patchedAddrs[i] = secBase + j;
          Log("  pattern %zu: ALREADY patched at RVA 0x%lx (section %.8s)\n",
              i, static_cast<DWORD>(section[s].VirtualAddress + j), section[s].Name);
          found = true;
          break;
        }
      }
    }

    if (!found)
      Log("  pattern %zu: NOT FOUND in any executable section\n", i);
  }

  ReleaseSRWLockExclusive(&g_patchLock);
}

static void UnpatchNvd3dumx(HMODULE hMod)
{
  AcquireSRWLockExclusive(&g_patchLock);

  BYTE *modBase = nullptr;
  const IMAGE_NT_HEADERS *nt = nullptr;
  if (!GetModuleImageBounds(hMod, &modBase, &nt))
  {
    ReleaseSRWLockExclusive(&g_patchLock);
    return;
  }

  BYTE *modEnd = modBase + nt->OptionalHeader.SizeOfImage;
  constexpr size_t kCount = sizeof(kPatterns) / sizeof(kPatterns[0]);

  // Restore only the exact addresses we patched (never re-scan unrelated code)
  for (size_t i = 0; i < kCount; ++i)
  {
    BYTE *addr = g_patchedAddrs[i];
    g_patchedAddrs[i] = nullptr;
    const PatternDef &p = kPatterns[i];

    if (!addr || addr < modBase || addr + p.len > modEnd)
      continue;

    if (memcmp(addr, p.patch, p.len) == 0)
    {
      if (WriteProtectedBytes(addr, p.orig, p.len))
        Log("  pattern %zu: RESTORED at RVA 0x%lx\n", i, static_cast<DWORD>(addr - modBase));
      else
        Log("  pattern %zu: restore failed (err: %lu)\n", i, GetLastError());
    }
  }

  ReleaseSRWLockExclusive(&g_patchLock);
}

/* -----------------------------------------------------------------------
 * API hooks
 * --------------------------------------------------------------------- */

// 1. GetWindowDisplayAffinity — spoof WDA_NONE so protected windows aren't flagged
static decltype(&GetWindowDisplayAffinity) Real_GetWindowDisplayAffinity = GetWindowDisplayAffinity;
static BOOL WINAPI Hook_GetWindowDisplayAffinity(HWND, DWORD *p)
{
  HookCallGuard guard;
  if (!p)
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }
  *p = WDA_NONE;
  return TRUE;
}

// 2. Module enumeration — return ERROR_NO_MORE_FILES so browser Widevine checks fail immediately
static decltype(&Module32FirstW) Real_Module32FirstW = Module32FirstW;
static BOOL WINAPI Hook_Module32FirstW(HANDLE, LPMODULEENTRY32W)
{
  HookCallGuard guard;
  SetLastError(ERROR_NO_MORE_FILES);
  return FALSE;
}

static decltype(&Module32NextW) Real_Module32NextW = Module32NextW;
static BOOL WINAPI Hook_Module32NextW(HANDLE, LPMODULEENTRY32W)
{
  HookCallGuard guard;
  SetLastError(ERROR_NO_MORE_FILES);
  return FALSE;
}

static decltype(&Module32First) Real_Module32First = Module32First;
static BOOL WINAPI Hook_Module32First(HANDLE, LPMODULEENTRY32)
{
  HookCallGuard guard;
  SetLastError(ERROR_NO_MORE_FILES);
  return FALSE;
}

static decltype(&Module32Next) Real_Module32Next = Module32Next;
static BOOL WINAPI Hook_Module32Next(HANDLE, LPMODULEENTRY32)
{
  HookCallGuard guard;
  SetLastError(ERROR_NO_MORE_FILES);
  return FALSE;
}

// 3. Dynamic loading — LoadLibraryA/W and LoadLibraryExA all funnel through LoadLibraryExW on Windows
static bool IsNvd3dumx(LPCWSTR name)
{
  if (!name)
    return false;
  const wchar_t *t = L"nvd3dumx.dll";
  size_t nl = wcslen(name), tl = wcslen(t);
  return (nl >= tl && _wcsicmp(name + nl - tl, t) == 0);
}

static decltype(&LoadLibraryExW) Real_LoadLibraryExW = LoadLibraryExW;
static HMODULE WINAPI Hook_LoadLibraryExW(LPCWSTR name, HANDLE f, DWORD flags)
{
  HookCallGuard guard;
  HMODULE h = Real_LoadLibraryExW(name, f, flags);
  if (h && IsNvd3dumx(name))
  {
    Log("nvd3dumx.dll loaded via LoadLibraryExW — patching\n");
    PatchNvd3dumx(h);
  }
  return h;
}

/* -----------------------------------------------------------------------
 * Detours transaction helpers (update sibling threads safely, zero heap alloc)
 * --------------------------------------------------------------------- */
static size_t CollectAndUpdateSiblingThreads(HANDLE *outHandles, size_t maxHandles)
{
  size_t count = 0;
  DWORD pid = GetCurrentProcessId();
  DWORD tid = GetCurrentThreadId();

  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (snap == INVALID_HANDLE_VALUE)
    return 0;

  THREADENTRY32 te = {sizeof(te)};
  if (Thread32First(snap, &te))
  {
    do
    {
      if (te.th32OwnerProcessID == pid && te.th32ThreadID != tid && count < maxHandles)
      {
        HANDLE hThread = OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
            FALSE, te.th32ThreadID);
        if (hThread)
        {
          DetourUpdateThread(hThread);
          outHandles[count++] = hThread;
        }
      }
    } while (Thread32Next(snap, &te));
  }
  CloseHandle(snap);
  return count;
}

static void CloseThreadHandles(HANDLE *handles, size_t count)
{
  for (size_t i = 0; i < count; ++i)
    CloseHandle(handles[i]);
}

static void InstallHooks()
{
  HANDLE siblings[256];
  DetourTransactionBegin();
  DetourUpdateThread(GetCurrentThread());
  size_t siblingCount = CollectAndUpdateSiblingThreads(siblings, 256);
#if IRP_PATCH_AFFINITY
  DetourAttach(reinterpret_cast<void **>(&Real_GetWindowDisplayAffinity), reinterpret_cast<void *>(Hook_GetWindowDisplayAffinity));
#endif
#if IRP_PATCH_MODULES
  DetourAttach(reinterpret_cast<void **>(&Real_Module32FirstW), reinterpret_cast<void *>(Hook_Module32FirstW));
  DetourAttach(reinterpret_cast<void **>(&Real_Module32NextW), reinterpret_cast<void *>(Hook_Module32NextW));
  DetourAttach(reinterpret_cast<void **>(&Real_Module32First), reinterpret_cast<void *>(Hook_Module32First));
  DetourAttach(reinterpret_cast<void **>(&Real_Module32Next), reinterpret_cast<void *>(Hook_Module32Next));
#endif
#if IRP_PATCH_NVD3DUMX
  DetourAttach(reinterpret_cast<void **>(&Real_LoadLibraryExW), reinterpret_cast<void *>(Hook_LoadLibraryExW));
#endif
  LONG err = DetourTransactionCommit();
  CloseThreadHandles(siblings, siblingCount);
  if (err != NO_ERROR)
    Log("DetourTransactionCommit (install) failed with error %ld\n", err);
}

static void RemoveHooks()
{
  HANDLE siblings[256];
  DetourTransactionBegin();
  DetourUpdateThread(GetCurrentThread());
  size_t siblingCount = CollectAndUpdateSiblingThreads(siblings, 256);
#if IRP_PATCH_AFFINITY
  DetourDetach(reinterpret_cast<void **>(&Real_GetWindowDisplayAffinity), reinterpret_cast<void *>(Hook_GetWindowDisplayAffinity));
#endif
#if IRP_PATCH_MODULES
  DetourDetach(reinterpret_cast<void **>(&Real_Module32FirstW), reinterpret_cast<void *>(Hook_Module32FirstW));
  DetourDetach(reinterpret_cast<void **>(&Real_Module32NextW), reinterpret_cast<void *>(Hook_Module32NextW));
  DetourDetach(reinterpret_cast<void **>(&Real_Module32First), reinterpret_cast<void *>(Hook_Module32First));
  DetourDetach(reinterpret_cast<void **>(&Real_Module32Next), reinterpret_cast<void *>(Hook_Module32Next));
#endif
#if IRP_PATCH_NVD3DUMX
  DetourDetach(reinterpret_cast<void **>(&Real_LoadLibraryExW), reinterpret_cast<void *>(Hook_LoadLibraryExW));
#endif
  LONG err = DetourTransactionCommit();
  CloseThreadHandles(siblings, siblingCount);
  if (err != NO_ERROR)
    Log("DetourTransactionCommit (remove) failed with error %ld\n", err);
}

/* -----------------------------------------------------------------------
 * DllMain
 * --------------------------------------------------------------------- */
BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID lpReserved)
{
  if (reason == DLL_PROCESS_ATTACH)
  {
    DisableThreadLibraryCalls(hInst);
    Log("=== ir_hook DllMain ATTACH (PID: %lu) affinity=%d modules=%d nvd3dumx=%d ===\n",
        GetCurrentProcessId(), IRP_PATCH_AFFINITY, IRP_PATCH_MODULES, IRP_PATCH_NVD3DUMX);
    InstallHooks();
    Log("Detours hooks installed\n");
#if IRP_PATCH_NVD3DUMX
    HMODULE hNvd = GetModuleHandleW(L"nvd3dumx.dll");
    if (hNvd)
    {
      Log("nvd3dumx.dll already loaded — patching now\n");
      PatchNvd3dumx(hNvd);
    }
#endif
  }
  else if (reason == DLL_PROCESS_DETACH)
  {
    Log("=== ir_hook DllMain DETACH (lpReserved: %p) ===\n", lpReserved);
    // Only safely unhook during explicit FreeLibrary (lpReserved == nullptr),
    // avoid touching memory during process termination.
    if (!lpReserved)
    {
      RemoveHooks();
#if IRP_PATCH_NVD3DUMX
      HMODULE hNvd = GetModuleHandleW(L"nvd3dumx.dll");
      if (hNvd)
        UnpatchNvd3dumx(hNvd);
#endif
      // Wait briefly for any in-flight hook call to unwind before the DLL is unmapped
      for (int i = 0; i < 50 && InterlockedCompareExchange(&g_activeHooks, 0, 0) > 0; ++i)
        Sleep(10);
      Log("Detours hooks removed and driver unpatched\n");
    }
  }
  return TRUE;
}
