#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windowsx.h>
#include <wininet.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <objbase.h>
#include <gdiplus.h>
#include <atomic>
#include <cmath>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <tuple>
#include "patcher.h"

#define IRP_WIDEN2(x) L##x
#define IRP_WIDEN(x) IRP_WIDEN2(x)

#ifndef IRP_VERSION_STR
#define IRP_VERSION_STR "0.0.0"
#endif
#ifndef IRP_VERSION_TAG
#define IRP_VERSION_TAG "v0.0.0"
#endif

static constexpr int kDlgW = 360;
static constexpr int kDlgH = 256;

static const wchar_t *kCurrentVersion = IRP_WIDEN(IRP_VERSION_TAG);
static const wchar_t *kVersionNum = IRP_WIDEN(IRP_VERSION_STR);
static const wchar_t *kRepoUrl = L"https://github.com/Abosmra/Instant-Replay-Patcher";
static const wchar_t *kTrustedUrlPrefix = L"https://github.com/Abosmra/Instant-Replay-Patcher/";
static const wchar_t *kReleasesUrl = L"https://github.com/Abosmra/Instant-Replay-Patcher/releases/latest";
static const wchar_t *kApiUrl = L"https://api.github.com/repos/Abosmra/Instant-Replay-Patcher/releases/latest";

enum class BtnId
{
  None,
  TogglePatch,
  ToggleInstall,
  UpdateBanner,
  StarFooter
};

enum class ToastType
{
  None,
  Success,
  Warning,
  Info,
  Error
};

static BtnId g_hoverBtn = BtnId::None;
static BtnId g_pressedBtn = BtnId::None;

static bool g_stInstall = false;
static bool g_stPatch = false;
static float g_animPatch = 0.0f;
static float g_animInstall = 0.0f;
static int g_dpi = 96;

static std::wstring g_toastMsg = L"Ready";
static ToastType g_toastType = ToastType::None;
static ULONGLONG g_toastTime = 0;

// Shared state between UI thread and background update-check thread
static std::mutex g_updateMutex;
static HWND g_hwnd = nullptr;
static bool g_updateAvailable = false;
static std::wstring g_latestTag;
static std::wstring g_releaseUrl;
static HINTERNET g_activeNet = nullptr;
static HINTERNET g_activeUrl = nullptr;
static std::atomic<bool> g_closing{false};
static std::thread g_updateThread;

/* -----------------------------------------------------------------------
 * Cached GDI+ fonts (rebuilt only on DPI change, released before GdiplusShutdown)
 * --------------------------------------------------------------------- */
struct DashboardFonts
{
  int dpi = 0;
  Gdiplus::FontFamily famMain;
  Gdiplus::FontFamily famSmall;
  Gdiplus::FontFamily famSemi;
  std::unique_ptr<Gdiplus::Font> cardTitle;
  std::unique_ptr<Gdiplus::Font> cardDesc;
  std::unique_ptr<Gdiplus::Font> toggleLabel;
  std::unique_ptr<Gdiplus::Font> toast;
  std::unique_ptr<Gdiplus::Font> footer;

  explicit DashboardFonts(int targetDpi)
      : dpi(targetDpi),
        famMain(ResolveMainFont()),
        famSmall(ResolveSmallFont()),
        famSemi(ResolveSemiFont())
  {
    float s = targetDpi / 96.0f;
    const Gdiplus::FontFamily *pMain = (famMain.GetLastStatus() == Gdiplus::Ok)
                                           ? &famMain
                                           : Gdiplus::FontFamily::GenericSansSerif();
    const Gdiplus::FontFamily *pSmall = (famSmall.GetLastStatus() == Gdiplus::Ok) ? &famSmall : pMain;
    bool hasSemi = (ResolveSemiFont()[0] != L'\0' && famSemi.GetLastStatus() == Gdiplus::Ok);
    const Gdiplus::FontFamily *pSemi = hasSemi ? &famSemi : pMain;
    INT semiStyle = hasSemi ? Gdiplus::FontStyleRegular : Gdiplus::FontStyleBold;

    // Windows 11 File Explorer / Fluent Type Ramp
    cardTitle = std::make_unique<Gdiplus::Font>(pSemi, 15.0f * s, semiStyle, Gdiplus::UnitPixel);
    cardDesc = std::make_unique<Gdiplus::Font>(pMain, 12.0f * s, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
    toggleLabel = std::make_unique<Gdiplus::Font>(pSemi, 12.5f * s, semiStyle, Gdiplus::UnitPixel);
    toast = std::make_unique<Gdiplus::Font>(pMain, 12.5f * s, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
    footer = std::make_unique<Gdiplus::Font>(pSmall, 10.5f * s, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
  }

  static const wchar_t *ResolveMainFont()
  {
    static const wchar_t *kName = []() {
      Gdiplus::FontFamily fam(L"Segoe UI Variable Text");
      return (fam.GetLastStatus() == Gdiplus::Ok) ? L"Segoe UI Variable Text" : L"Segoe UI";
    }();
    return kName;
  }

  static const wchar_t *ResolveSmallFont()
  {
    static const wchar_t *kName = []() {
      Gdiplus::FontFamily fam(L"Segoe UI Variable Small");
      return (fam.GetLastStatus() == Gdiplus::Ok) ? L"Segoe UI Variable Small" : ResolveMainFont();
    }();
    return kName;
  }

  static const wchar_t *ResolveSemiFont()
  {
    static const wchar_t *kName = []() {
      Gdiplus::FontFamily fam(L"Segoe UI Variable Text Semibold");
      if (fam.GetLastStatus() == Gdiplus::Ok)
        return L"Segoe UI Variable Text Semibold";
      Gdiplus::FontFamily fam2(L"Segoe UI Semibold");
      if (fam2.GetLastStatus() == Gdiplus::Ok)
        return L"Segoe UI Semibold";
      return L"";
    }();
    return kName;
  }
};

static std::unique_ptr<DashboardFonts> g_fonts;

static DashboardFonts &GetFonts(int dpi)
{
  if (!g_fonts || g_fonts->dpi != dpi)
    g_fonts = std::make_unique<DashboardFonts>(dpi);
  return *g_fonts;
}

/* -----------------------------------------------------------------------
 * Version parsing & thread-safe update checking
 * --------------------------------------------------------------------- */
static bool ParseVersion(const std::wstring &v, int &major, int &minor, int &patch)
{
  major = minor = patch = 0;
  size_t i = 0;
  while (i < v.size() && (v[i] == L'v' || v[i] == L'V' || !iswdigit(v[i])))
    i++;
  if (i >= v.size())
    return false;
  return swscanf_s(v.c_str() + i, L"%d.%d.%d", &major, &minor, &patch) >= 1;
}

static bool IsNewerVersion(const std::wstring &currentVer, const std::wstring &latestVer)
{
  int cMaj = 0, cMin = 0, cPat = 0;
  int lMaj = 0, lMin = 0, lPat = 0;
  if (!ParseVersion(currentVer, cMaj, cMin, cPat) || !ParseVersion(latestVer, lMaj, lMin, lPat))
    return false;
  return std::tie(lMaj, lMin, lPat) > std::tie(cMaj, cMin, cPat);
}

static std::wstring ExtractJsonField(const std::string &json, const std::string &key)
{
  std::string pattern = "\"" + key + "\":\"";
  size_t pos = json.find(pattern);
  if (pos == std::string::npos)
  {
    pattern = "\"" + key + "\": \"";
    pos = json.find(pattern);
    if (pos == std::string::npos)
      return L"";
  }
  pos += pattern.length();
  size_t endPos = json.find('"', pos);
  if (endPos == std::string::npos)
    return L"";
  std::string val = json.substr(pos, endPos - pos);
  return std::wstring(val.begin(), val.end());
}

static bool IsTrustedReleaseUrl(const std::wstring &url)
{
  if (url.rfind(kTrustedUrlPrefix, 0) != 0)
    return false;
  for (wchar_t ch : url)
  {
    if (ch <= 0x20 || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'\\')
      return false;
  }
  return true;
}

static void CloseActiveInternetHandles()
{
  HINTERNET hUrl = nullptr;
  HINTERNET hNet = nullptr;
  {
    std::lock_guard<std::mutex> lock(g_updateMutex);
    hUrl = g_activeUrl;
    g_activeUrl = nullptr;
    hNet = g_activeNet;
    g_activeNet = nullptr;
  }
  if (hUrl)
    InternetCloseHandle(hUrl);
  if (hNet)
    InternetCloseHandle(hNet);
}

static bool GetUpdateSnapshot(std::wstring *outTag = nullptr, std::wstring *outUrl = nullptr)
{
  std::lock_guard<std::mutex> lock(g_updateMutex);
  if (outTag)
    *outTag = g_latestTag;
  if (outUrl)
    *outUrl = g_releaseUrl;
  return g_updateAvailable;
}

static void CheckForUpdatesAsync()
{
  g_closing.store(false);
  g_updateThread = std::thread([]() {
    std::wstring userAgent = std::wstring(L"InstantReplayPatcher/") + kVersionNum;
    HINTERNET hNet = InternetOpenW(userAgent.c_str(), INTERNET_OPEN_TYPE_PRECONFIG, nullptr, nullptr, 0);
    if (!hNet)
      return;

    DWORD timeoutMs = 5000;
    InternetSetOptionW(hNet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeoutMs, sizeof(timeoutMs));
    InternetSetOptionW(hNet, INTERNET_OPTION_SEND_TIMEOUT, &timeoutMs, sizeof(timeoutMs));
    InternetSetOptionW(hNet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeoutMs, sizeof(timeoutMs));

    {
      std::lock_guard<std::mutex> lock(g_updateMutex);
      if (g_closing.load())
      {
        InternetCloseHandle(hNet);
        return;
      }
      g_activeNet = hNet;
    }

    DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE | INTERNET_FLAG_NO_CACHE_WRITE;
    HINTERNET hUrl = InternetOpenUrlW(hNet, kApiUrl, nullptr, 0, flags, 0);
    if (!hUrl)
    {
      CloseActiveInternetHandles();
      return;
    }

    {
      std::lock_guard<std::mutex> lock(g_updateMutex);
      if (g_closing.load())
      {
        InternetCloseHandle(hUrl);
        hNet = g_activeNet;
        g_activeNet = nullptr;
        if (hNet)
          InternetCloseHandle(hNet);
        return;
      }
      g_activeUrl = hUrl;
    }

    std::string resp;
    constexpr size_t kMaxRespBytes = 256 * 1024;
    char buf[4096];
    DWORD readBytes = 0;
    while (!g_closing.load() &&
           InternetReadFile(hUrl, buf, sizeof(buf), &readBytes) &&
           readBytes > 0)
    {
      if (resp.size() + readBytes > kMaxRespBytes)
        break;
      resp.append(buf, readBytes);
    }

    CloseActiveInternetHandles();
    if (g_closing.load())
      return;

    std::wstring tag = ExtractJsonField(resp, "tag_name");
    std::wstring url = ExtractJsonField(resp, "html_url");

    if (!tag.empty() && IsNewerVersion(kCurrentVersion, tag))
    {
      HWND notifyHwnd = nullptr;
      {
        std::lock_guard<std::mutex> lock(g_updateMutex);
        if (!g_closing.load())
        {
          g_updateAvailable = true;
          g_latestTag = tag;
          g_releaseUrl = IsTrustedReleaseUrl(url) ? url : kReleasesUrl;
          notifyHwnd = g_hwnd;
        }
      }
      if (notifyHwnd)
        PostMessageW(notifyHwnd, WM_APP + 1, 0, 0);
    }
  });
}

static void StopUpdateCheck()
{
  g_closing.store(true);
  {
    std::lock_guard<std::mutex> lock(g_updateMutex);
    g_hwnd = nullptr;
  }
  CloseActiveInternetHandles();
  if (g_updateThread.joinable())
    g_updateThread.join();
}

/* -----------------------------------------------------------------------
 * Status & actions
 * --------------------------------------------------------------------- */
static void SetToast(HWND hwnd, const std::wstring &msg, ToastType type)
{
  g_toastMsg = msg;
  g_toastType = type;
  g_toastTime = GetTickCount64();
  if (hwnd)
    InvalidateRect(hwnd, nullptr, FALSE);
}

static void RefreshStatus(HWND hwnd, bool initial = false)
{
  bool newInstall = IsInstalled();
  bool newPatch = IsPatchInMemory();
  if (initial)
  {
    g_stInstall = newInstall;
    g_stPatch = newPatch;
    g_animInstall = newInstall ? 1.0f : 0.0f;
    g_animPatch = newPatch ? 1.0f : 0.0f;
    InvalidateRect(hwnd, nullptr, FALSE);
  }
  else if (newInstall != g_stInstall || newPatch != g_stPatch)
  {
    g_stInstall = newInstall;
    g_stPatch = newPatch;
    SetTimer(hwnd, 2, 16, nullptr);
    InvalidateRect(hwnd, nullptr, FALSE);
  }
}

static void ActionApplyNow(HWND hwnd)
{
  bool anyNvRunning = false;
  DWORD pid = FindNvContainer(&anyNvRunning);
  if (!pid)
  {
    if (anyNvRunning)
      SetToast(hwnd, L"Turn ON Instant Replay in NVIDIA App first", ToastType::Warning);
    else
      SetToast(hwnd, L"NVIDIA App is not running", ToastType::Warning);
    return;
  }
  if (IsPatchInMemory())
  {
    SetToast(hwnd, L"Fix is already active", ToastType::Info);
    return;
  }
  std::wstring dll = ExtractDll();
  if (dll.empty())
  {
    SetToast(hwnd, L"Failed to prepare patch files", ToastType::Error);
    return;
  }
  if (DoInject(pid, dll.c_str()))
    SetToast(hwnd, L"Fix applied! Instant Replay is now active", ToastType::Success);
  else
    SetToast(hwnd, L"Failed to apply fix. Make sure Instant Replay is on", ToastType::Error);
}

static void ActionRemove(HWND hwnd)
{
  DWORD pid = FindNvContainer();
  if (!pid || !IsPatchInMemory())
  {
    SetToast(hwnd, L"Fix is not currently active", ToastType::Info);
    return;
  }
  if (DoEject(pid))
    SetToast(hwnd, L"Fix turned off for this session", ToastType::Success);
  else
    SetToast(hwnd, L"Failed to turn off the fix", ToastType::Error);
}

static void ActionInstall(HWND hwnd)
{
  if (IsInstalled())
  {
    SetToast(hwnd, L"Auto-start is already enabled", ToastType::Info);
    return;
  }
  DWORD pid = FindNvContainer();
  if (pid && !IsPatchInMemory())
  {
    std::wstring dll = ExtractDll();
    if (!dll.empty())
      DoInject(pid, dll.c_str());
  }
  if (DoInstallRunKey())
    SetToast(hwnd, L"Enabled! Fix will run automatically on startup", ToastType::Success);
  else
    SetToast(hwnd, L"Failed to enable auto-start", ToastType::Error);
}

static void ActionUninstall(HWND hwnd)
{
  if (!IsInstalled())
  {
    SetToast(hwnd, L"Auto-start is not enabled", ToastType::Info);
    return;
  }
  DWORD pid = FindNvContainer();
  if (pid)
    DoEject(pid);
  if (DoUninstallRunKey())
    SetToast(hwnd, L"Auto-start disabled", ToastType::Success);
  else
    SetToast(hwnd, L"Failed to disable auto-start", ToastType::Error);
}

/* -----------------------------------------------------------------------
 * Shared layout & hit testing
 * --------------------------------------------------------------------- */
struct DashboardLayout
{
  Gdiplus::RectF card1;
  Gdiplus::RectF card2;
  Gdiplus::RectF togglePatchHit;
  Gdiplus::RectF toggleInstallHit;
  Gdiplus::RectF toast;
  Gdiplus::RectF footer;
};

static DashboardLayout ComputeLayout(float width, float s)
{
  DashboardLayout lay;
  float cardX = 16.0f * s;
  float cardW = width - 32.0f * s;
  float cardH = 72.0f * s;

  lay.card1 = Gdiplus::RectF(cardX, 16.0f * s, cardW, cardH);
  lay.card2 = Gdiplus::RectF(cardX, 98.0f * s, cardW, cardH);

  // Generous clickable hitboxes covering the On/Off label + toggle switch track
  float hitW = 86.0f * s;
  float hitH = 44.0f * s;
  float hitX = cardX + cardW - 14.0f * s - hitW;
  lay.togglePatchHit = Gdiplus::RectF(hitX, lay.card1.Y + (cardH - hitH) / 2.0f, hitW, hitH);
  lay.toggleInstallHit = Gdiplus::RectF(hitX, lay.card2.Y + (cardH - hitH) / 2.0f, hitW, hitH);

  lay.toast = Gdiplus::RectF(cardX, 182.0f * s, cardW, 34.0f * s);
  lay.footer = Gdiplus::RectF(cardX, 224.0f * s, cardW, 18.0f * s);
  return lay;
}

static bool IsButtonEnabled(BtnId id)
{
  switch (id)
  {
  case BtnId::TogglePatch:
  case BtnId::ToggleInstall:
  case BtnId::StarFooter:
    return true;
  case BtnId::UpdateBanner:
    return GetUpdateSnapshot() && (g_toastType == ToastType::None);
  default:
    return false;
  }
}

static BtnId HitTestClient(HWND h, LPARAM l)
{
  float s = g_dpi / 96.0f;
  RECT cr;
  GetClientRect(h, &cr);
  float width = static_cast<float>(cr.right - cr.left);
  float x = static_cast<float>(GET_X_LPARAM(l));
  float y = static_cast<float>(GET_Y_LPARAM(l));

  DashboardLayout lay = ComputeLayout(width, s);
  if (lay.togglePatchHit.Contains(x, y))
    return BtnId::TogglePatch;
  if (lay.toggleInstallHit.Contains(x, y))
    return BtnId::ToggleInstall;
  if (GetUpdateSnapshot() && (g_toastType == ToastType::None) && lay.toast.Contains(x, y))
    return BtnId::UpdateBanner;
  if (lay.footer.Contains(x, y))
    return BtnId::StarFooter;
  return BtnId::None;
}

/* -----------------------------------------------------------------------
 * Drawing primitives
 * --------------------------------------------------------------------- */
static void AddRoundedRect(Gdiplus::GraphicsPath &path, const Gdiplus::RectF &rect, float radius)
{
  float d = radius * 2.0f;
  if (d > rect.Width)
    d = rect.Width;
  if (d > rect.Height)
    d = rect.Height;

  path.AddArc(rect.X, rect.Y, d, d, 180.0f, 90.0f);
  path.AddArc(rect.X + rect.Width - d, rect.Y, d, d, 270.0f, 90.0f);
  path.AddArc(rect.X + rect.Width - d, rect.Y + rect.Height - d, d, d, 0.0f, 90.0f);
  path.AddArc(rect.X, rect.Y + rect.Height - d, d, d, 90.0f, 90.0f);
  path.CloseFigure();
}

static Gdiplus::Color LerpColor(const Gdiplus::Color &a, const Gdiplus::Color &b, float t)
{
  auto blend = [t](BYTE x, BYTE y) -> BYTE {
    return static_cast<BYTE>(x + (y - x) * t + 0.5f);
  };
  return Gdiplus::Color(
      blend(a.GetA(), b.GetA()),
      blend(a.GetR(), b.GetR()),
      blend(a.GetG(), b.GetG()),
      blend(a.GetB(), b.GetB()));
}

static void DrawToggleSwitch(
    Gdiplus::Graphics &g,
    const Gdiplus::RectF &trackRect,
    float progress,
    bool hovered,
    bool pressed,
    float s)
{
  Gdiplus::GraphicsPath trackPath;
  AddRoundedRect(trackPath, trackRect, trackRect.Height / 2.0f);

  Gdiplus::Color offBg = pressed ? Gdiplus::Color(255, 20, 23, 28)
                       : hovered ? Gdiplus::Color(255, 36, 41, 49)
                                 : Gdiplus::Color(255, 28, 31, 37);
  Gdiplus::Color onBg = pressed ? Gdiplus::Color(255, 98, 156, 0)
                      : hovered ? Gdiplus::Color(255, 134, 208, 0)
                                : Gdiplus::Color(255, 118, 185, 0);

  Gdiplus::Color offBorder = hovered ? Gdiplus::Color(255, 138, 148, 164)
                                     : Gdiplus::Color(255, 102, 110, 124);
  Gdiplus::Color trackBg = LerpColor(offBg, onBg, progress);
  Gdiplus::Color trackBorder = LerpColor(offBorder, onBg, progress);

  Gdiplus::SolidBrush trackBr(trackBg);
  g.FillPath(&trackBr, &trackPath);

  Gdiplus::Pen trackPen(trackBorder, 1.25f * s);
  g.DrawPath(&trackPen, &trackPath);

  // WinUI 3 Fluent thumb micro-interaction (slight grow on hover, stretch on press)
  float baseDia = 14.0f * s;
  float thumbH = hovered ? 15.0f * s : baseDia;
  float thumbW = pressed ? 17.0f * s : thumbH;
  float pad = (trackRect.Height - thumbH) / 2.0f;
  float minX = trackRect.X + pad;
  float maxX = trackRect.X + trackRect.Width - pad - thumbW;
  float thumbX = minX + (maxX - minX) * progress;
  float thumbY = trackRect.Y + (trackRect.Height - thumbH) / 2.0f;

  Gdiplus::Color offThumb = hovered ? Gdiplus::Color(255, 224, 230, 238)
                                    : Gdiplus::Color(255, 180, 188, 200);
  Gdiplus::Color onThumb(255, 18, 20, 23);
  Gdiplus::SolidBrush thumbBr(LerpColor(offThumb, onThumb, progress));

  Gdiplus::RectF thumbRect(thumbX, thumbY, thumbW, thumbH);
  Gdiplus::GraphicsPath thumbPath;
  AddRoundedRect(thumbPath, thumbRect, thumbH / 2.0f);
  g.FillPath(&thumbBr, &thumbPath);
}

static void DrawToggleCard(
    Gdiplus::Graphics &g,
    const Gdiplus::RectF &cardRect,
    const wchar_t *title,
    const wchar_t *desc,
    bool active,
    float progress,
    BtnId toggleId,
    float s,
    const DashboardFonts &fonts)
{
  bool hovered = (g_hoverBtn == toggleId);
  bool pressed = (g_pressedBtn == toggleId);

  Gdiplus::GraphicsPath cardPath;
  AddRoundedRect(cardPath, cardRect, 8.0f * s);

  Gdiplus::SolidBrush cardBgBr(Gdiplus::Color(255, 26, 29, 34));
  g.FillPath(&cardBgBr, &cardPath);
  Gdiplus::Color borderClr = hovered ? Gdiplus::Color(255, 56, 63, 76) : Gdiplus::Color(255, 42, 47, 56);
  Gdiplus::Pen cardBorderPen(borderClr, 1.0f);
  g.DrawPath(&cardBorderPen, &cardPath);

  Gdiplus::StringFormat sfNear;
  sfNear.SetAlignment(Gdiplus::StringAlignmentNear);
  sfNear.SetLineAlignment(Gdiplus::StringAlignmentCenter);

  float textMaxW = cardRect.Width - 112.0f * s;
  Gdiplus::RectF titleRect(cardRect.X + 16.0f * s, cardRect.Y + 15.0f * s, textMaxW, 20.0f * s);
  Gdiplus::SolidBrush titleBr(Gdiplus::Color(255, 240, 242, 245));
  g.DrawString(title, -1, fonts.cardTitle.get(), titleRect, &sfNear, &titleBr);

  Gdiplus::RectF descRect(cardRect.X + 16.0f * s, cardRect.Y + 38.0f * s, textMaxW, 17.0f * s);
  Gdiplus::SolidBrush descBr(Gdiplus::Color(255, 138, 145, 158));
  g.DrawString(desc, -1, fonts.cardDesc.get(), descRect, &sfNear, &descBr);

  // Toggle track on the right, vertically centered
  float trackW = 44.0f * s;
  float trackH = 22.0f * s;
  float trackX = cardRect.X + cardRect.Width - 16.0f * s - trackW;
  float trackY = cardRect.Y + (cardRect.Height - trackH) / 2.0f;
  Gdiplus::RectF trackRect(trackX, trackY, trackW, trackH);

  // "On" / "Off" state label directly left of the switch
  Gdiplus::StringFormat sfFar;
  sfFar.SetAlignment(Gdiplus::StringAlignmentFar);
  sfFar.SetLineAlignment(Gdiplus::StringAlignmentCenter);
  Gdiplus::RectF labelRect(trackX - 36.0f * s, trackY, 28.0f * s, trackH);
  Gdiplus::Color labelClr = active ? Gdiplus::Color(255, 118, 185, 0) : Gdiplus::Color(255, 138, 145, 158);
  Gdiplus::SolidBrush labelBr(labelClr);
  g.DrawString(active ? L"On" : L"Off", -1, fonts.toggleLabel.get(), labelRect, &sfFar, &labelBr);

  DrawToggleSwitch(g, trackRect, progress, hovered, pressed, s);
}

static void DrawToast(
    Gdiplus::Graphics &g,
    const Gdiplus::RectF &rect,
    const std::wstring &msg,
    ToastType type,
    float s,
    Gdiplus::Font &font)
{
  Gdiplus::GraphicsPath path;
  AddRoundedRect(path, rect, 6.0f * s);

  Gdiplus::Color bgClr, borderClr, textClr;
  switch (type)
  {
  case ToastType::Success:
    bgClr = Gdiplus::Color(255, 16, 36, 12);
    borderClr = Gdiplus::Color(255, 35, 75, 20);
    textClr = Gdiplus::Color(255, 118, 185, 0);
    break;
  case ToastType::Warning:
    bgClr = Gdiplus::Color(255, 40, 32, 10);
    borderClr = Gdiplus::Color(255, 85, 65, 15);
    textClr = Gdiplus::Color(255, 245, 180, 40);
    break;
  case ToastType::Error:
    bgClr = Gdiplus::Color(255, 40, 14, 14);
    borderClr = Gdiplus::Color(255, 80, 25, 25);
    textClr = Gdiplus::Color(255, 245, 80, 80);
    break;
  case ToastType::Info:
    bgClr = Gdiplus::Color(255, 14, 28, 45);
    borderClr = Gdiplus::Color(255, 25, 55, 90);
    textClr = Gdiplus::Color(255, 80, 160, 245);
    break;
  default:
    bgClr = Gdiplus::Color(255, 20, 23, 27);
    borderClr = Gdiplus::Color(255, 34, 38, 45);
    textClr = Gdiplus::Color(255, 110, 116, 128);
    break;
  }

  Gdiplus::SolidBrush bgBr(bgClr);
  g.FillPath(&bgBr, &path);

  Gdiplus::Pen pen(borderClr, 1.0f);
  g.DrawPath(&pen, &path);

  Gdiplus::SolidBrush textBr(textClr);
  Gdiplus::StringFormat sf;
  sf.SetAlignment(Gdiplus::StringAlignmentCenter);
  sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
  g.DrawString(msg.c_str(), -1, &font, rect, &sf, &textBr);
}

static void DrawUpdateBanner(
    Gdiplus::Graphics &g,
    const Gdiplus::RectF &rect,
    const std::wstring &latestTag,
    bool hovered,
    bool pressed,
    float s,
    Gdiplus::Font &font)
{
  Gdiplus::GraphicsPath path;
  AddRoundedRect(path, rect, 6.0f * s);

  Gdiplus::Color bgClr = pressed ? Gdiplus::Color(255, 28, 22, 10)
                       : hovered ? Gdiplus::Color(255, 42, 32, 14)
                                 : Gdiplus::Color(255, 34, 26, 12);
  Gdiplus::Color borderClr = hovered ? Gdiplus::Color(255, 180, 140, 35)
                                     : Gdiplus::Color(255, 110, 85, 20);
  Gdiplus::Color textClr = Gdiplus::Color(255, 251, 191, 36);

  Gdiplus::SolidBrush bgBr(bgClr);
  g.FillPath(&bgBr, &path);

  Gdiplus::Pen pen(borderClr, 1.0f);
  g.DrawPath(&pen, &path);

  std::wstring text = L"\x26A1 Update available: " + latestTag + L" \x2014 Click to download";
  Gdiplus::SolidBrush textBr(textClr);
  Gdiplus::StringFormat sf;
  sf.SetAlignment(Gdiplus::StringAlignmentCenter);
  sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
  g.DrawString(text.c_str(), -1, &font, rect, &sf, &textBr);
}

static void DrawStarFooter(
    Gdiplus::Graphics &g,
    const Gdiplus::RectF &rect,
    bool hovered,
    Gdiplus::Font &font)
{
  Gdiplus::Color textClr = hovered ? Gdiplus::Color(255, 175, 195, 220)
                                   : Gdiplus::Color(255, 95, 108, 122);
  Gdiplus::SolidBrush textBr(textClr);
  Gdiplus::StringFormat sf;
  sf.SetAlignment(Gdiplus::StringAlignmentCenter);
  sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

  const wchar_t *text = L"Enjoying the app? Star on GitHub & share with friends \x2605";
  g.DrawString(text, -1, &font, rect, &sf, &textBr);
}

static void RenderDashboard(Gdiplus::Graphics &g, int width, int height, int dpi)
{
  float s = dpi / 96.0f;
  Gdiplus::SolidBrush bgBrush(Gdiplus::Color(255, 18, 20, 23));
  g.FillRectangle(&bgBrush, 0, 0, width, height);

  const DashboardFonts &fonts = GetFonts(dpi);
  DashboardLayout lay = ComputeLayout(static_cast<float>(width), s);

  DrawToggleCard(g, lay.card1,
                 L"Current Session",
                 L"Applies fix now (resets on restart)",
                 g_stPatch, g_animPatch, BtnId::TogglePatch,
                 s, fonts);

  DrawToggleCard(g, lay.card2,
                 L"Start with Windows",
                 L"Auto-applies fix silently on login",
                 g_stInstall, g_animInstall, BtnId::ToggleInstall,
                 s, fonts);

  std::wstring latestTag;
  bool updateAvailable = GetUpdateSnapshot(&latestTag);

  if (g_toastType != ToastType::None)
  {
    DrawToast(g, lay.toast, g_toastMsg, g_toastType, s, *fonts.toast);
  }
  else if (updateAvailable)
  {
    bool hov = (g_hoverBtn == BtnId::UpdateBanner);
    bool prs = (g_pressedBtn == BtnId::UpdateBanner);
    DrawUpdateBanner(g, lay.toast, latestTag, hov, prs, s, *fonts.toast);
  }
  else
  {
    DrawToast(g, lay.toast, g_toastMsg, ToastType::None, s, *fonts.toast);
  }

  DrawStarFooter(g, lay.footer, (g_hoverBtn == BtnId::StarFooter), *fonts.footer);
}

/* -----------------------------------------------------------------------
 * Window procedure
 * --------------------------------------------------------------------- */
static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l)
{
  switch (m)
  {
  case WM_PAINT:
  {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(h, &ps);
    RECT cr;
    GetClientRect(h, &cr);
    int width = cr.right - cr.left;
    int height = cr.bottom - cr.top;

    HDC memDC = CreateCompatibleDC(hdc);
    HBITMAP memBmp = CreateCompatibleBitmap(hdc, width, height);
    HGDIOBJ oldBmp = SelectObject(memDC, memBmp);

    {
      Gdiplus::Graphics g(memDC);
      g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
      g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);
      RenderDashboard(g, width, height, g_dpi);
    }

    BitBlt(hdc, 0, 0, width, height, memDC, 0, 0, SRCCOPY);
    SelectObject(memDC, oldBmp);
    DeleteObject(memBmp);
    DeleteDC(memDC);
    EndPaint(h, &ps);
    return 0;
  }

  case WM_ERASEBKGND:
    return 1;

  case WM_DPICHANGED:
  {
    g_dpi = HIWORD(w);
    const auto *suggested = reinterpret_cast<const RECT *>(l);
    if (suggested)
    {
      SetWindowPos(h, nullptr,
                   suggested->left, suggested->top,
                   suggested->right - suggested->left,
                   suggested->bottom - suggested->top,
                   SWP_NOZORDER | SWP_NOACTIVATE);
    }
    InvalidateRect(h, nullptr, FALSE);
    return 0;
  }

  case WM_SETCURSOR:
    if (g_hoverBtn != BtnId::None)
    {
      SetCursor(LoadCursorW(nullptr, reinterpret_cast<LPCWSTR>(IDC_HAND)));
      return TRUE;
    }
    break;

  case WM_MOUSEMOVE:
  {
    BtnId hit = HitTestClient(h, l);
    if (!IsButtonEnabled(hit))
      hit = BtnId::None;

    if (hit != g_hoverBtn)
    {
      g_hoverBtn = hit;
      InvalidateRect(h, nullptr, FALSE);
    }

    TRACKMOUSEEVENT tme = {sizeof(tme), TME_LEAVE, h, 0};
    TrackMouseEvent(&tme);
    return 0;
  }

  case WM_MOUSELEAVE:
    if (g_hoverBtn != BtnId::None || g_pressedBtn != BtnId::None)
    {
      g_hoverBtn = BtnId::None;
      g_pressedBtn = BtnId::None;
      InvalidateRect(h, nullptr, FALSE);
    }
    return 0;

  case WM_LBUTTONDOWN:
  {
    BtnId hit = HitTestClient(h, l);
    if (IsButtonEnabled(hit))
    {
      g_pressedBtn = hit;
      SetCapture(h);
      InvalidateRect(h, nullptr, FALSE);
    }
    return 0;
  }

  case WM_LBUTTONUP:
  {
    if (GetCapture() == h)
      ReleaseCapture();

    if (g_pressedBtn != BtnId::None)
    {
      BtnId hit = HitTestClient(h, l);
      BtnId fired = (hit == g_pressedBtn) ? g_pressedBtn : BtnId::None;
      g_pressedBtn = BtnId::None;
      g_hoverBtn = IsButtonEnabled(hit) ? hit : BtnId::None;
      InvalidateRect(h, nullptr, FALSE);

      if (fired == BtnId::TogglePatch)
      {
        if (g_stPatch)
          ActionRemove(h);
        else
          ActionApplyNow(h);
        RefreshStatus(h);
      }
      else if (fired == BtnId::ToggleInstall)
      {
        if (g_stInstall)
          ActionUninstall(h);
        else
          ActionInstall(h);
        RefreshStatus(h);
      }
      else if (fired == BtnId::UpdateBanner)
      {
        std::wstring releaseUrl;
        GetUpdateSnapshot(nullptr, &releaseUrl);
        const wchar_t *targetUrl = IsTrustedReleaseUrl(releaseUrl) ? releaseUrl.c_str() : kReleasesUrl;
        ShellExecuteW(nullptr, L"open", targetUrl, nullptr, nullptr, SW_SHOWNORMAL);
      }
      else if (fired == BtnId::StarFooter)
      {
        ShellExecuteW(nullptr, L"open", kRepoUrl, nullptr, nullptr, SW_SHOWNORMAL);
      }
    }
    return 0;
  }

  case WM_APP + 1:
    InvalidateRect(h, nullptr, FALSE);
    return 0;

  case WM_TIMER:
    if (w == 1)
    {
      if (g_toastType != ToastType::None && (GetTickCount64() - g_toastTime > 5000))
      {
        g_toastType = ToastType::None;
        g_toastMsg = L"Ready";
        InvalidateRect(h, nullptr, FALSE);
      }
      RefreshStatus(h);
    }
    else if (w == 2)
    {
      auto step = [](float &cur, bool targetBool) -> bool {
        float target = targetBool ? 1.0f : 0.0f;
        float diff = target - cur;
        if (std::fabs(diff) < 0.015f)
        {
          cur = target;
          return false;
        }
        cur += diff * 0.35f;
        return true;
      };
      bool anim1 = step(g_animPatch, g_stPatch);
      bool anim2 = step(g_animInstall, g_stInstall);
      if (!anim1 && !anim2)
        KillTimer(h, 2);
      InvalidateRect(h, nullptr, FALSE);
    }
    return 0;

  case WM_CLOSE:
    DestroyWindow(h);
    return 0;

  case WM_DESTROY:
    KillTimer(h, 1);
    KillTimer(h, 2);
    {
      std::lock_guard<std::mutex> lock(g_updateMutex);
      g_hwnd = nullptr;
    }
    PostQuitMessage(0);
    return 0;
  }

  return DefWindowProcW(h, m, w, l);
}

static void CenterWindow(HWND hwnd)
{
  RECT rc;
  GetWindowRect(hwnd, &rc);
  SetWindowPos(hwnd, HWND_TOP,
               (GetSystemMetrics(SM_CXSCREEN) - (rc.right - rc.left)) / 2,
               (GetSystemMetrics(SM_CYSCREEN) - (rc.bottom - rc.top)) / 2,
               0, 0, SWP_NOSIZE);
}

void ShowDialog()
{
  Gdiplus::GdiplusStartupInput gdiInput;
  ULONG_PTR gdiToken = 0;
  Gdiplus::GdiplusStartup(&gdiToken, &gdiInput, nullptr);

  HDC tmpDC = GetDC(nullptr);
  g_dpi = GetDeviceCaps(tmpDC, LOGPIXELSY);
  ReleaseDC(nullptr, tmpDC);

  HICON hAppIcon = static_cast<HICON>(LoadImageW(
      GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_APP_ICON),
      IMAGE_ICON, MulDiv(32, g_dpi, 96), MulDiv(32, g_dpi, 96), LR_SHARED));

  WNDCLASSEXW wc = {sizeof(wc)};
  wc.style = CS_HREDRAW | CS_VREDRAW;
  wc.lpfnWndProc = WndProc;
  wc.hInstance = GetModuleHandleW(nullptr);
  wc.hbrBackground = nullptr;
  wc.lpszClassName = L"IRPatcherWindow";
  wc.hCursor = LoadCursorW(nullptr, reinterpret_cast<LPCWSTR>(IDC_ARROW));
  wc.hIcon = hAppIcon;
  wc.hIconSm = hAppIcon;
  RegisterClassExW(&wc);

  constexpr DWORD kStyle = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
  constexpr DWORD kExStyle = WS_EX_APPWINDOW;

  int scaledW = MulDiv(kDlgW, g_dpi, 96);
  int scaledH = MulDiv(kDlgH, g_dpi, 96);
  RECT wr = {0, 0, scaledW, scaledH};
  AdjustWindowRectEx(&wr, kStyle, FALSE, kExStyle);

  HWND hwnd = CreateWindowExW(
      kExStyle,
      L"IRPatcherWindow", L"Instant Replay Patcher",
      kStyle,
      CW_USEDEFAULT, CW_USEDEFAULT, wr.right - wr.left, wr.bottom - wr.top,
      nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);

  BOOL dark = TRUE;
  DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
  {
    std::lock_guard<std::mutex> lock(g_updateMutex);
    g_hwnd = hwnd;
  }

  RefreshStatus(hwnd, true);
  SetTimer(hwnd, 1, 1500, nullptr);

  CheckForUpdatesAsync();

  CenterWindow(hwnd);
  ShowWindow(hwnd, SW_SHOW);
  UpdateWindow(hwnd);

  MSG msg;
  while (GetMessageW(&msg, nullptr, 0, 0))
  {
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }

  StopUpdateCheck();
  g_fonts.reset();
  Gdiplus::GdiplusShutdown(gdiToken);
}
