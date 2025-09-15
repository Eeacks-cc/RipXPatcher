#include "pch.h"
#include <winhttp.h>

#include "minhook/include/MinHook.h"
#include "Hijack.h"
#include "PatternScan.h"

void* og_discarded;

WINHTTP_STATUS_CALLBACK pCallBack = nullptr;
void* pBase = nullptr;

const wchar_t* wResponseActivated = L"NUCv6\nmtact\n \n \n111\n21\nfrtrl";

void* og;
HINTERNET __stdcall hkWinHttpOpen
(
    _In_opt_z_ LPCWSTR pszAgentW,
    _In_ DWORD dwAccessType,
    _In_opt_z_ LPCWSTR pszProxyW,
    _In_opt_z_ LPCWSTR pszProxyBypassW,
    _In_ DWORD dwFlags
)
{
    dwAccessType = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY; // proxy = sniffer

    if ((dwFlags & WINHTTP_FLAG_SECURE_DEFAULTS) == WINHTTP_FLAG_SECURE_DEFAULTS)   // cancel secure flag
    {
        dwFlags &= ~WINHTTP_FLAG_SECURE_DEFAULTS;
    }

    return reinterpret_cast<decltype(hkWinHttpOpen)*>(og)(pszAgentW, dwAccessType, pszProxyW, pszProxyBypassW, dwFlags);
}

WINHTTP_STATUS_CALLBACK
WINAPI
hkWinHttpSetStatusCallback
(
    IN HINTERNET hInternet,
    IN WINHTTP_STATUS_CALLBACK lpfnInternetCallback,
    IN DWORD dwNotificationFlags,
    IN DWORD_PTR dwReserved
)
{

    pCallBack = lpfnInternetCallback;
    return (WINHTTP_STATUS_CALLBACK)0xDEADBEEF;
}

BOOL
WINAPI
hkWinHttpSendRequest
(
    IN HINTERNET hRequest,
    _In_reads_opt_(dwHeadersLength) LPCWSTR lpszHeaders,
    IN DWORD dwHeadersLength,
    _In_reads_bytes_opt_(dwOptionalLength) LPVOID lpOptional,
    IN DWORD dwOptionalLength,
    IN DWORD dwTotalLength,
    IN DWORD_PTR dwContext
)
{
    /*
        case 0x40000:
          v15 = *lpvStatusInformation;
          if ( !*lpvStatusInformation )
          {
            VerifyResponse(hInternet, dwContext);
            goto LABEL_41;
          }
          v16 = operator new(v15 + 1);
          memset(v16, 0, v15 + 1);
          if ( !WinHttpReadData(hRequest, v16, v15, 0i64) )
          {
            v17 = byte_15358C341;
            if ( byte_15358C341 )
            {
              sub_140211F70(4, 5710i64, 0xFFFFFFFF, 0i64, 0i64);
              v17 = byte_15358C341;
            }
            if ( byte_15358C39C && !v17 )
              MessageBoxWrapped(0i64, 11605, 5710i64, 0xFFFFFFFFi64);
            j_j_free(v16);
            goto LABEL_41;
          }
          break;
    
    */
    if(pCallBack)
    {
        *(bool*)((uintptr_t)pBase + 0x1358C341) = true;
        *(DWORD*)((uintptr_t)pBase + 0x1358C398) = 58;

        wchar_t* tempchar = (wchar_t*)malloc(58); // its free by callback
        memcpy(tempchar, wResponseActivated, 58);
        *(const wchar_t**)((uintptr_t)pBase + 0x1358C390) = tempchar;

        DWORD statusInfo = 0;
        pCallBack(0, 0, 0x40000, &statusInfo, 0);
    }
    return true;
}

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    if (ul_reason_for_call == DLL_PROCESS_ATTACH)
    {
        sneakyevil_DllHijack::Initialize();
           
        pBase = GetModuleHandleA(0);
        MH_Initialize();
        MH_CreateHookApi(L"winhttp.dll", "WinHttpOpen", hkWinHttpOpen, &og);

        // 84 C0 75 19 B8 87 2E 00 00 33 C9
        // 84 C0 EB 19 B8 87 2E 00 00 33 C9
        uint8_t* ForceVerifyCodePatch = Utils::PatternScan(pBase, "84 C0 75 19 B8 87 2E 00 00 33 C9");
        if (ForceVerifyCodePatch)
        {
            DWORD old;
            VirtualProtect(ForceVerifyCodePatch, 0x4, PAGE_EXECUTE_READWRITE, &old);
            
            *(ForceVerifyCodePatch + 0x2) = 0xEB;
            
            VirtualProtect(ForceVerifyCodePatch, 0x4, old, &old);

            MH_CreateHookApi(L"winhttp.dll", "WinHttpSendRequest", hkWinHttpSendRequest, &og_discarded);
            MH_CreateHookApi(L"winhttp.dll", "WinHttpSetStatusCallback", hkWinHttpSetStatusCallback, &og_discarded);
        }

        // key is stored at Computer\HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\{48697427-6E27-4D69-7820-526970437574}\4.0.0



        MH_EnableHook(MH_ALL_HOOKS);
    }
    return TRUE;
}

