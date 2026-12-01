#include "stdafx.h"
#include <tlhelp32.h>
#include "SysHlp.h"
#include "NtHlp.h"
#include "VersionHelpers.h"
#include <Shlwapi.h>
#include <ShellAPI.h>
#include <WinIoCtl.h>
#include <CommDlg.h>
#include <Commctrl.h>
#include <string>

SHSTDAPI_(BOOL) SHGetSpecialFolderPathW(__reserved HWND hwnd, __out_ecount(MAX_PATH) LPWSTR pszPath, __in int csidl, __in BOOL fCreate);

BOOL _Is64BitOS = -1;
BOOL _IsRunasAdmin = -1;
SystemVersion currentVersion = SystemVersionUnknow;
DWORD currentWindowsMajor = 0;
WCHAR szTempPath[MAX_PATH];
std::wstring szErrorCodeBuffer;

UINT  SysHlp::GetWindowsBulidVersion() {

	if (currentWindowsMajor == 0) {
		HKEY hKey;
		DWORD err;

		if (Is64BitOS()) err = RegOpenKeyEx(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hKey);
		else err = RegOpenKeyEx(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_WOW64_64KEY | KEY_READ, &hKey);

		if (err == ERROR_SUCCESS)
		{
			TCHAR bulidver[MAX_PATH] = { 0 };
			DWORD bulidverLength = MAX_PATH;
			DWORD bulidverType = REG_SZ;
			err = RegQueryValueEx(hKey, L"CurrentBuildNumber", 0, &bulidverType, (LPBYTE)&bulidver, &bulidverLength);
			if (err == ERROR_SUCCESS)
				currentWindowsMajor = static_cast<DWORD>(_wtoll(bulidver));
		}
	}
	return currentWindowsMajor;
}
SystemVersion SysHlp::GetSystemVersion()
{
	if (currentVersion == SystemVersionUnknow) {
		if (IsWindows7OrGreater())
			currentVersion = SystemVersionWindows7OrLater;
		else if (IsWindowsVistaOrGreater())
			currentVersion = SystemVersionWindows7OrLater;
		else if (IsWindowsXPSP2OrGreater())
			currentVersion = SystemVersionWindowsXP;
		else currentVersion = SystemVersionNotSupport;
	}
	return currentVersion;
}

bool SysHlp::RunApplication(LPCWSTR path, LPCWSTR cmd)
{
	return (INT)ShellExecute(NULL, L"open", path, cmd, NULL, SW_NORMAL) > 32;
}
bool SysHlp::RunApplicationPriviledge(LPCWSTR path, LPCWSTR cmd)
{
	return (INT)ShellExecute(NULL, (currentVersion == SystemVersionWindowsXP ?  L"open" : L"runas"), path, cmd, NULL, SW_NORMAL) > 32;
}

LPCWSTR SysHlp::ConvertErrorCodeToString(DWORD ErrorCode)
{
	HLOCAL LocalAddress = NULL;
	FormatMessage(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_FROM_SYSTEM,
		NULL, ErrorCode, 0, (LPWSTR)&LocalAddress, 0, NULL);
	szErrorCodeBuffer = (LPCWSTR)LocalAddress;
	if (szErrorCodeBuffer.size() >= 2 && szErrorCodeBuffer.substr(szErrorCodeBuffer.size() - 2, 2) == L"\r\n")
		szErrorCodeBuffer = szErrorCodeBuffer.substr(0, szErrorCodeBuffer.size() - 2);
	LocalFree(LocalAddress);
	return szErrorCodeBuffer.c_str();
}
LPCWSTR SysHlp::ConvertLasyErrorToString()
{
	return ConvertErrorCodeToString(GetLastError());
}
bool  SysHlp::CheckIsPortabilityDevice(LPCWSTR path) {
	//
//path: "\\\\?\\F:"
#define IOCTL_STORAGE_QUERY_PROPERTY   CTL_CODE(IOCTL_STORAGE_BASE, 0x0500, METHOD_BUFFERED, FILE_ANY_ACCESS)
	typedef  struct _STORAGE_DEVICE_DESCRIPTOR
	{
		DWORD Version;                DWORD Size;
		BYTE  DeviceType;             BYTE  DeviceTypeModifier;
		BOOLEAN RemovableMedia;       BOOLEAN CommandQueueing;
		DWORD VendorIdOffset;         DWORD ProductIdOffset;
		DWORD ProductRevisionOffset;  DWORD SerialNumberOffset;
		STORAGE_BUS_TYPE BusType;     DWORD RawPropertiesLength;
		BYTE  RawDeviceProperties[1];
	} STORAGE_DEVICE_DESCRIPTOR;

	HANDLE hDisk;
	STORAGE_DEVICE_DESCRIPTOR devDesc;
	DWORD query[3] = { 0,0,1588180 };

	DWORD cbBytesReturned;

	TCHAR szBuf[300];
	wsprintf(szBuf, L"\\\\?\\%C:", path[0]);
	hDisk = CreateFile(szBuf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
		NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hDisk == INVALID_HANDLE_VALUE)
		return false;

	if (DeviceIoControl(hDisk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
		&devDesc, sizeof(devDesc), &cbBytesReturned, NULL))
	{
		if (devDesc.BusType == BusTypeUsb)
		{
			CloseHandle(hDisk);
			return true;
		}
	}
	return false;
}
bool SysHlp::CheckIsDesktop(LPCWSTR path)
{
	wchar_t desktopPath[MAX_PATH];
	if (!SHGetSpecialFolderPathW(0, desktopPath, 0x0010, 0))
		return FALSE;
	return wcscmp(desktopPath, path) == 0;
}

LPCWSTR SysHlp::GetTempPath()
{
	::GetTempPath(MAX_PATH, szTempPath);
	return szTempPath;
}

bool SysHlp::EnableDebugPriv(const wchar_t * name)
{
	HANDLE hToken;
	TOKEN_PRIVILEGES tp;
	LUID luid;
	//打开进程令牌环
	OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken);
	//获得进程本地唯一ID
	LookupPrivilegeValue(NULL, name, &luid);

	tp.PrivilegeCount = 1;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	tp.Privileges[0].Luid = luid;
	//调整权限
	return AdjustTokenPrivileges(hToken, 0, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL);
}
bool SysHlp::IsRunasAdmin()
{
	if (_IsRunasAdmin = -1)
	{
		BOOL bElevated = FALSE;
		HANDLE hToken = NULL;

		// Get current process token
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
			return FALSE;

		TOKEN_ELEVATION tokenEle;
		DWORD dwRetLen = 0;

		// Retrieve token elevation information
		if (GetTokenInformation(hToken, TokenElevation, &tokenEle, sizeof(tokenEle), &dwRetLen))
		{
			if (dwRetLen == sizeof(tokenEle))
			{
				bElevated = tokenEle.TokenIsElevated;
			}
		}

		CloseHandle(hToken);
		_IsRunasAdmin = bElevated;
	}
	return _IsRunasAdmin;
}
bool SysHlp::Is64BitOS()
{
	if (_Is64BitOS == -1)
	{
		BOOL bRetVal = FALSE;
		SYSTEM_INFO si = { 0 };

		GetNativeSystemInfo(&si);
		if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
			si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_IA64)
			bRetVal = TRUE;
		_Is64BitOS = bRetVal;
	}
	return _Is64BitOS;
}
bool SysHlp::CopyToClipBoard(LPCWSTR str)
{
	if (OpenClipboard(NULL))
	{
		int len = (wcslen(str) + 1) * sizeof(wchar_t);
		HGLOBAL hmem = GlobalAlloc(GHND, len);
		void* pmem = GlobalLock(hmem);
		EmptyClipboard();
		memcpy_s(pmem, len, str, len);
		SetClipboardData(CF_UNICODETEXT, hmem);
		CloseClipboard();
		GlobalFree(hmem);
		return true;
	}
	return false;
}
void SysHlp::OpenUrl(LPCWSTR str)
{
	ShellExecute(NULL, L"open", str, NULL, NULL, SW_SHOW);
}
bool SysHlp::ChooseFileSingal(HWND hWnd, LPCWSTR startDir, LPCWSTR title, LPCWSTR fileFilter, LPCWSTR fileName, LPCWSTR defExt, LPCWSTR strrs, size_t bufsize)
{
	if (strrs) {
		OPENFILENAME ofn;
		TCHAR szFile[MAX_PATH];
		if (fileName != 0 && wcslen(fileName) != 0)
			wcscpy_s(szFile, fileName);
		ZeroMemory(&ofn, sizeof(OPENFILENAME));
		ofn.lStructSize = sizeof(OPENFILENAME);
		ofn.hwndOwner = hWnd;
		ofn.lpstrFile = szFile;
		ofn.lpstrFile[0] = '\0';
		ofn.nMaxFile = sizeof(szFile);
		ofn.nFilterIndex = 1;
		ofn.lpstrFilter = fileFilter;
		ofn.lpstrDefExt = defExt;
		ofn.lpstrFileTitle = (LPWSTR)title;
		ofn.nMaxFileTitle = 0;
		ofn.lpstrInitialDir = startDir;
		ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;
		if (GetOpenFileName(&ofn))
		{
			//显示选择的文件。 szFile
			wcscpy_s((LPWSTR)strrs, bufsize, szFile);
			return TRUE;
		}
	}
	return 0;
}
bool SysHlp::HotKeyCtlToKeyCode(int code, UINT *outModf, UINT* outVk) {
	WORD loword = LOWORD(code);
	BYTE mode = HIBYTE(loword);

	if ((mode & HOTKEYF_ALT) == HOTKEYF_ALT)
		*outModf |= MOD_ALT;
	if ((mode & HOTKEYF_CONTROL) == HOTKEYF_CONTROL)
		*outModf |= MOD_CONTROL;
	if ((mode & HOTKEYF_SHIFT) == HOTKEYF_SHIFT)
		*outModf |= MOD_SHIFT;

	*outVk = LOBYTE(code);
	return true;
}

//////////////////////////////////////////////////////////////////////////
// 以 SYSTEM 权限 / 自定义进程名启动本程序
//////////////////////////////////////////////////////////////////////////

bool SysHlp::IsRunAsSystem()
{
	HANDLE hToken = NULL;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
		return false;

	BOOL isSystem = FALSE;
	SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
	PSID pSystemSid = NULL;
	if (AllocateAndInitializeSid(&ntAuthority, 1, SECURITY_LOCAL_SYSTEM_RID,
		0, 0, 0, 0, 0, 0, 0, &pSystemSid))
	{
		CheckTokenMembership(hToken, pSystemSid, &isSystem);
		FreeSid(pSystemSid);
	}
	CloseHandle(hToken);
	return isSystem == TRUE;
}

// 用当前会话里 winlogon.exe 的 SYSTEM 令牌启动新进程（进程仍在当前会话，界面可见）
bool SysHlp::LaunchAsSystem(LPCWSTR exePath, LPCWSTR cmdLine, LPCWSTR workDir)
{
	if (IsRunAsSystem())
		return false;

	EnableDebugPriv(SE_DEBUG_NAME);
	EnableDebugPriv(SE_ASSIGNPRIMARYTOKEN_NAME);
	EnableDebugPriv(SE_INCREASE_QUOTA_NAME);
	EnableDebugPriv(SE_IMPERSONATE_NAME);

	DWORD currentSession = 0xFFFFFFFF;
	ProcessIdToSessionId(GetCurrentProcessId(), &currentSession);

	bool launched = false;
	HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (hSnap == INVALID_HANDLE_VALUE)
		return false;

	PROCESSENTRY32W pe;
	ZeroMemory(&pe, sizeof(pe));
	pe.dwSize = sizeof(pe);
	if (Process32FirstW(hSnap, &pe))
	{
		do
		{
			if (lstrcmpiW(pe.szExeFile, L"winlogon.exe") != 0)
				continue;

			DWORD sessionId = 0xFFFFFFFF;
			if (!ProcessIdToSessionId(pe.th32ProcessID, &sessionId) || sessionId != currentSession)
				continue;

			HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe.th32ProcessID);
			if (!hProcess)
				hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
			if (!hProcess)
				continue;

			HANDLE hToken = NULL;
			if (OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY, &hToken))
			{
				HANDLE hDupToken = NULL;
				if (DuplicateTokenEx(hToken, MAXIMUM_ALLOWED, NULL, SecurityImpersonation,
					TokenPrimary, &hDupToken))
				{
					STARTUPINFOW si;
					ZeroMemory(&si, sizeof(si));
					si.cb = sizeof(si);
					si.lpDesktop = (LPWSTR)L"winsta0\\default";
					PROCESS_INFORMATION pi;
					ZeroMemory(&pi, sizeof(pi));

					BOOL ok = CreateProcessAsUserW(hDupToken, exePath, (LPWSTR)cmdLine,
						NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT, NULL, (LPWSTR)workDir, &si, &pi);
					if (!ok)
						ok = CreateProcessWithTokenW(hDupToken, 0, exePath, (LPWSTR)cmdLine,
							CREATE_UNICODE_ENVIRONMENT, NULL, (LPWSTR)workDir, &si, &pi);

					if (ok)
					{
						launched = true;
						CloseHandle(pi.hThread);
						CloseHandle(pi.hProcess);
					}
					CloseHandle(hDupToken);
				}
				CloseHandle(hToken);
			}
			CloseHandle(hProcess);
			if (launched)
				break;
		} while (Process32NextW(hSnap, &pe));
	}
	CloseHandle(hSnap);
	return launched;
}

// 把自身复制一份为 svchost.exe 后再启动，任务管理器里显示为 svchost.exe
bool SysHlp::LaunchAsSvchost(LPCWSTR exePath, LPCWSTR cmdLineArgs, LPCWSTR workDir)
{
	WCHAR tempPath[MAX_PATH];
	if (!::GetTempPathW(MAX_PATH, tempPath))
		return false;

	WCHAR targetDir[MAX_PATH];
	swprintf_s(targetDir, L"%sJiYuTrainer", tempPath);

	if (GetFileAttributesW(targetDir) == INVALID_FILE_ATTRIBUTES)
	{
		if (!CreateDirectoryW(targetDir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
			return false;
	}

	WCHAR targetExe[MAX_PATH];
	swprintf_s(targetExe, L"%s\\svchost.exe", targetDir);

	SetFileAttributesW(targetExe, FILE_ATTRIBUTE_NORMAL);
	if (!CopyFileW(exePath, targetExe, FALSE))
	{
		// 复制失败通常是因为上一份 svchost.exe 还在运行，这时直接用现有文件启动
		if (GetFileAttributesW(targetExe) == INVALID_FILE_ATTRIBUTES)
			return false;
	}

	WCHAR cmdLine[MAX_PATH * 2];
	swprintf_s(cmdLine, L"\"%s\" %s", targetExe, cmdLineArgs);

	STARTUPINFOW si;
	ZeroMemory(&si, sizeof(si));
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi;
	ZeroMemory(&pi, sizeof(pi));

	if (!CreateProcessW(targetExe, cmdLine, NULL, NULL, FALSE,
		CREATE_UNICODE_ENVIRONMENT, NULL, targetDir, &si, &pi))
		return false;

	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return true;
}

// ==== 随机进程名 + 守护保活 ====
// 生成一个看起来像系统组件的随机文件名
static void JYTMakeRandomExeName(WCHAR* name, size_t cch)
{
	static LPCWSTR prefixes[] = {
		L"conhost_", L"dllhost_", L"RuntimeBroker_", L"taskhostw_", L"svchost_"
	};
	DWORD t = GetTickCount();
	DWORD pid = GetCurrentProcessId();
	unsigned v1 = (unsigned)((t ^ (pid << 8) ^ (pid >> 3)) & 0xFFFFFF);
	unsigned v2 = (unsigned)(((t >> 13) ^ (pid << 4)) & 0xFF);
	swprintf_s(name, cch, L"%s%06X%02X.exe", prefixes[(t + pid) % 5], v1, v2);
}

// 保证 %TEMP%\JiYuTrainer 目录存在
static bool JYTPrepareTempDir(WCHAR* dir, size_t cch)
{
	WCHAR tempPath[MAX_PATH];
	if (!::GetTempPathW(MAX_PATH, tempPath))
		return false;
	swprintf_s(dir, cch, L"%sJiYuTrainer", tempPath);
	if (GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES)
	{
		if (!CreateDirectoryW(dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
			return false;
	}
	return true;
}

// 用 ini 路径派生一个稳定的 IPC 名字
static void JYTMakeIpcName(WCHAR* out, size_t cch, LPCWSTR prefix, LPCWSTR iniPath)
{
	unsigned h = 2166136261u;
	for (LPCWSTR p = iniPath; p && *p; ++p)
	{
		h ^= (unsigned)(*p & 0xFFFF);
		h *= 16777619u;
	}
	swprintf_s(out, cch, L"%s%08X", prefix, h);
}

// 清掉目录里以前留下的随机名副本（正在运行的删不掉，忽略错误）
static void JYTCleanOldCopies(LPCWSTR dir, LPCWSTR keep)
{
	WCHAR pattern[MAX_PATH];
	swprintf_s(pattern, L"%s\\*.exe", dir);
	WIN32_FIND_DATAW fd;
	HANDLE hFind = FindFirstFileW(pattern, &fd);
	if (!hFind)
		return;
	do
	{
		if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
			continue;
		if (keep && lstrcmpiW(fd.cFileName, keep) == 0)
			continue;
		WCHAR full[MAX_PATH];
		swprintf_s(full, L"%s\\%s", dir, fd.cFileName);
		DeleteFileW(full);
	} while (FindNextFileW(hFind, &fd));
	FindClose(hFind);
}

// 把自身复制成一个随机名字的 exe 并启动（用于第一次进入随机名模式）
bool SysHlp::LaunchRandomInstance(LPCWSTR exePath, LPCWSTR cmdLineArgs, LPCWSTR workDir)
{
	WCHAR dir[MAX_PATH];
	if (!JYTPrepareTempDir(dir, MAX_PATH))
		return false;

	WCHAR name[MAX_PATH], target[MAX_PATH];
	JYTMakeRandomExeName(name, MAX_PATH);
	swprintf_s(target, L"%s\\%s", dir, name);

	SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL);
	if (!CopyFileW(exePath, target, FALSE))
		return false;

	WCHAR cmdLine[MAX_PATH * 2];
	swprintf_s(cmdLine, L"\"%s\" %s", target, cmdLineArgs);

	STARTUPINFOW si;
	ZeroMemory(&si, sizeof(si));
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi;
	ZeroMemory(&pi, sizeof(pi));

	if (!CreateProcessW(target, cmdLine, NULL, NULL, FALSE,
		CREATE_UNICODE_ENVIRONMENT, NULL, dir, &si, &pi))
		return false;

	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return true;
}

// 启动守护进程（svchost.exe），已经有了就不再起
bool SysHlp::EnsureRandomWatchdog(LPCWSTR iniPath, LPCWSTR workDir, DWORD targetPid)
{
	WCHAR dir[MAX_PATH];
	if (!JYTPrepareTempDir(dir, MAX_PATH))
		return false;

	WCHAR mutexName[64];
	JYTMakeIpcName(mutexName, 64, L"Local\\JYTWD_", iniPath);
	HANDLE hExist = OpenMutexW(SYNCHRONIZE, FALSE, mutexName);
	if (hExist)
	{
		CloseHandle(hExist);
		return true;
	}

	WCHAR self[MAX_PATH];
	if (!GetModuleFileNameW(NULL, self, MAX_PATH))
		return false;

	WCHAR wdExe[MAX_PATH];
	swprintf_s(wdExe, L"%s\\svchost.exe", dir);
	SetFileAttributesW(wdExe, FILE_ATTRIBUTE_NORMAL);
	if (!CopyFileW(self, wdExe, FALSE))
	{
		if (GetFileAttributesW(wdExe) == INVALID_FILE_ATTRIBUTES)
			return false;
	}

	WCHAR cmdLine[MAX_PATH * 3];
	swprintf_s(cmdLine, L"\"%s\" -watchdog -target %u -ini \"%s\"", wdExe, (unsigned)targetPid, iniPath);

	STARTUPINFOW si;
	ZeroMemory(&si, sizeof(si));
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi;
	ZeroMemory(&pi, sizeof(pi));

	if (!CreateProcessW(wdExe, cmdLine, NULL, NULL, FALSE,
		CREATE_UNICODE_ENVIRONMENT, NULL, dir, &si, &pi))
		return false;

	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return true;
}

// 守护进程主循环：主进程没了就换个新名字重新拉起
int SysHlp::RunWatchdogLoop(LPCWSTR iniPath, LPCWSTR workDir, DWORD targetPid)
{
	WCHAR dir[MAX_PATH];
	if (!JYTPrepareTempDir(dir, MAX_PATH))
		return -1;

	WCHAR mutexName[64], eventName[64];
	JYTMakeIpcName(mutexName, 64, L"Local\\JYTWD_", iniPath);
	JYTMakeIpcName(eventName, 64, L"Local\\JYTWDSTOP_", iniPath);

	HANDLE hMutex = CreateMutexW(NULL, FALSE, mutexName);
	if (!hMutex)
		return -1;
	if (GetLastError() == ERROR_ALREADY_EXISTS)
	{
		CloseHandle(hMutex);
		return 0;
	}

	HANDLE hStop = CreateEventW(NULL, TRUE, FALSE, eventName);

	// 先等当前正在运行的实例退出，避免一上来就重复拉起
	if (targetPid != 0)
	{
		HANDLE hTarget = OpenProcess(SYNCHRONIZE, FALSE, targetPid);
		if (hTarget)
		{
			WaitForSingleObject(hTarget, INFINITE);
			CloseHandle(hTarget);
		}
	}

	WCHAR self[MAX_PATH];
	if (!GetModuleFileNameW(NULL, self, MAX_PATH))
	{
		CloseHandle(hStop);
		CloseHandle(hMutex);
		return -1;
	}

	for (int i = 0; i < 200; i++)
	{
		if (hStop && WaitForSingleObject(hStop, 0) == WAIT_OBJECT_0)
			break;
		if (i > 0)
			Sleep(2000);

		WCHAR name[MAX_PATH], target[MAX_PATH];
		JYTMakeRandomExeName(name, MAX_PATH);
		swprintf_s(target, L"%s\\%s", dir, name);

		JYTCleanOldCopies(dir, L"svchost.exe");
		SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL);
		if (!CopyFileW(self, target, FALSE))
			continue;

		WCHAR cmdLine[MAX_PATH * 3];
		swprintf_s(cmdLine, L"\"%s\" -random -ini \"%s\"", target, iniPath);

		STARTUPINFOW si;
		ZeroMemory(&si, sizeof(si));
		si.cb = sizeof(si);
		PROCESS_INFORMATION pi;
		ZeroMemory(&pi, sizeof(pi));

		if (!CreateProcessW(target, cmdLine, NULL, NULL, FALSE,
			CREATE_UNICODE_ENVIRONMENT, NULL, dir, &si, &pi))
			continue;

		CloseHandle(pi.hThread);
		WaitForSingleObject(pi.hProcess, INFINITE);
		CloseHandle(pi.hProcess);
	}

	if (hStop) CloseHandle(hStop);
	CloseHandle(hMutex);
	return 0;
}

// 正常退出时通知守护：别再拉起了
void SysHlp::SignalWatchdogStop(LPCWSTR iniPath)
{
	WCHAR eventName[64];
	JYTMakeIpcName(eventName, 64, L"Local\\JYTWDSTOP_", iniPath);
	HANDLE hEvent = OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName);
	if (hEvent)
	{
		SetEvent(hEvent);
		CloseHandle(hEvent);
	}
}
