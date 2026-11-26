#include <windows.h>

#if defined(WOW64)
#include "Syscalls-WoW64.h"
#else
#include "Syscalls.h"
#endif

#include "beacon.h"
#include "pgrep.h"
#include "wmi.h"
#include "wmi.c"

#define WMI_QUERY_PROCESSES	L"SELECT Name, ProcessId FROM Win32_Process"

static VOID ParsePattern(_In_ LPCWSTR lpwPattern, _Out_ BOOL* pbIsPid, _Out_ DWORD* pdwPid) {
    *pbIsPid = TRUE;
    *pdwPid = 0;

    // All-digit input is treated as a process id, anything else as a name.
    for (DWORD i = 0; lpwPattern[i] != L'\0'; i++) {
        if (lpwPattern[i] < L'0' || lpwPattern[i] > L'9') {
            *pbIsPid = FALSE;
            break;
        }
    }
    if (*pbIsPid) {
        *pdwPid = (DWORD)MSVCRT$wcstoul(lpwPattern, NULL, 10);
    }
}

static BOOL MatchPattern(_In_ BOOL bIsPid, _In_ DWORD dwPid, _In_ LPCWSTR lpwPattern, _In_ ULONG ulPid, _In_ LPCWSTR lpwName) {
    if (lpwName == NULL) {
        return FALSE;
    }
    return bIsPid
        ? (ulPid == dwPid)
        : (SHLWAPI$StrStrIW(lpwName, lpwPattern) != NULL);
}

// Accumulates output and prints it with a single BeaconPrintf at the end,
// so the beacon console shows one output block instead of one per match.
typedef struct _OUTBUF {
    LPWSTR wszBuf;
    SIZE_T used;
    SIZE_T cap;
    BOOL bOverflow;
} OUTBUF;

#define OUTBUF_CAP_CHARS 0x8000

static VOID OutInit(_Out_ OUTBUF* pOut) {
    pOut->wszBuf = (LPWSTR)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, OUTBUF_CAP_CHARS * sizeof(WCHAR));
    pOut->used = 0;
    pOut->cap = OUTBUF_CAP_CHARS - 1;
    pOut->bOverflow = (pOut->wszBuf == NULL);
}

static VOID OutAppend(_Out_ OUTBUF* pOut, _In_ LPCWSTR lpwLine) {
    SIZE_T len;
    if (pOut->bOverflow) {
        return;
    }
    len = MSVCRT$wcslen(lpwLine);
    if (pOut->used + len > pOut->cap) {
        pOut->bOverflow = TRUE;
        return;
    }
    MSVCRT$wcscpy_s(pOut->wszBuf + pOut->used, pOut->cap - pOut->used + 1, lpwLine);
    pOut->used += len;
}

static VOID OutAppendMatch(_Out_ OUTBUF* pOut, _In_ ULONG ulPid, _In_ LPCWSTR lpwName) {
    WCHAR wszLine[600];
    if (pOut->bOverflow) {
        return;
    }
    MSVCRT$swprintf_s(wszLine, 600, L"%lu %ls\n", ulPid, lpwName != NULL ? lpwName : L"");
    OutAppend(pOut, wszLine);
}

static VOID OutPrint(_In_ OUTBUF* pOut) {
    if (pOut->wszBuf != NULL) {
        BeaconPrintf(CALLBACK_OUTPUT, "%ls", pOut->wszBuf);
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, pOut->wszBuf);
        pOut->wszBuf = NULL;
    }
}

VOID Pgrep(_In_ LPCWSTR lpwPattern) {
    NTSTATUS status;
    PSYSTEM_PROCESSES pProcInfo = NULL;
    LPVOID pProcInfoBuffer = NULL;
    SIZE_T procInfoSize = 0x10000;
    ULONG uReturnLength = 0;
    BOOL bFound = FALSE;
    BOOL bIsPid = TRUE;
    DWORD dwPid = 0;
    OUTBUF out;

    if (lpwPattern == NULL || lpwPattern[0] == L'\0') {
        BeaconPrintf(CALLBACK_ERROR, "Usage: pgrep <name|id> [host]\n");
        return;
    }

    ParsePattern(lpwPattern, &bIsPid, &dwPid);
    OutInit(&out);

    do {
        pProcInfoBuffer = NULL;
        status = ZwAllocateVirtualMemory(NtCurrentProcess(), &pProcInfoBuffer, 0, &procInfoSize, MEM_COMMIT, PAGE_READWRITE);
        if (status != STATUS_SUCCESS) {
            BeaconPrintf(CALLBACK_ERROR, "Failed to allocate memory.\n");
            return;
        }

        status = ZwQuerySystemInformation(SystemProcessInformation, pProcInfoBuffer, (ULONG)procInfoSize, &uReturnLength);
        if (status == STATUS_INFO_LENGTH_MISMATCH) {
            ZwFreeVirtualMemory(NtCurrentProcess(), &pProcInfoBuffer, &procInfoSize, MEM_RELEASE);
            procInfoSize += uReturnLength;
        }
    } while (status != STATUS_SUCCESS);

    pProcInfo = (PSYSTEM_PROCESSES)pProcInfoBuffer;
    while (pProcInfo != NULL) {
        ULONG ulPid = HandleToULong(pProcInfo->ProcessId);

        if (MatchPattern(bIsPid, dwPid, lpwPattern, ulPid, pProcInfo->ProcessName.Buffer)) {
            OutAppendMatch(&out, ulPid, pProcInfo->ProcessName.Buffer);
            bFound = TRUE;
        }

        if (pProcInfo->NextEntryDelta == 0) {
            break;
        }
        pProcInfo = (PSYSTEM_PROCESSES)(((LPBYTE)pProcInfo) + pProcInfo->NextEntryDelta);
    }

    if (!bFound) {
        OutAppend(&out, L"process not found\n");
    }
    OutPrint(&out);

    ZwFreeVirtualMemory(NtCurrentProcess(), &pProcInfoBuffer, &procInfoSize, MEM_RELEASE);
    return;
}

VOID PgrepRemote(_In_ LPCWSTR lpwPattern, _In_ LPCWSTR lpwHost) {
    HRESULT hr;
    WMI wmi;
    BOOL bIsPid = TRUE;
    DWORD dwPid = 0;
    BOOL bFound = FALSE;
    IWbemClassObject* pObj = NULL;
    WCHAR wszResource[512];
    OUTBUF out;

    if (lpwPattern == NULL || lpwPattern[0] == L'\0') {
        BeaconPrintf(CALLBACK_ERROR, "Usage: pgrep <name|id> [host]\n");
        return;
    }

    ParsePattern(lpwPattern, &bIsPid, &dwPid);
    OutInit(&out);

    MSVCRT$swprintf_s(wszResource, 512, L"\\\\%ls\\root\\cimv2", lpwHost);

    hr = Wmi_Initialize(&wmi);
    if (FAILED(hr)) {
        BeaconPrintf(CALLBACK_ERROR, "Wmi_Initialize failed: 0x%08lx\n", hr);
        return;
    }

    hr = Wmi_Connect(&wmi, wszResource);
    if (FAILED(hr)) {
        Wmi_Finalize(&wmi);
        return;
    }

    hr = Wmi_Query(&wmi, WMI_QUERY_PROCESSES);
    if (FAILED(hr)) {
        Wmi_Finalize(&wmi);
        return;
    }

    while (Wmi_Next(&wmi, &pObj) == S_OK) {
        VARIANT varName;
        VARIANT varPid;
        LPCWSTR lpwName = NULL;
        ULONG ulPid = 0;

        OLEAUT32$VariantInit(&varName);
        OLEAUT32$VariantInit(&varPid);

        if (SUCCEEDED(pObj->lpVtbl->Get(pObj, L"Name", 0, &varName, NULL, NULL)) && varName.vt == VT_BSTR) {
            lpwName = varName.bstrVal;
        }
        if (SUCCEEDED(pObj->lpVtbl->Get(pObj, L"ProcessId", 0, &varPid, NULL, NULL))) {
            if (varPid.vt == VT_I4 || varPid.vt == VT_UI4) {
                ulPid = varPid.ulVal;
            } else if (varPid.vt == VT_BSTR) {
                ulPid = (ULONG)MSVCRT$wcstoul(varPid.bstrVal, NULL, 10);
            }
        }

        if (MatchPattern(bIsPid, dwPid, lpwPattern, ulPid, lpwName)) {
            OutAppendMatch(&out, ulPid, lpwName);
            bFound = TRUE;
        }

        OLEAUT32$VariantClear(&varName);
        OLEAUT32$VariantClear(&varPid);
        pObj->lpVtbl->Release(pObj);
    }

    if (!bFound) {
        OutAppend(&out, L"process not found\n");
    }
    OutPrint(&out);

    Wmi_Finalize(&wmi);
    return;
}

VOID go(_In_ PCHAR Args, _In_ ULONG Length) {
    datap parser;
    BeaconDataParse(&parser, Args, Length);

    LPCWSTR lpwPattern = (LPCWSTR)BeaconDataExtract(&parser, NULL);
    LPCWSTR lpwHost    = (LPCWSTR)BeaconDataExtract(&parser, NULL);

    if (lpwHost != NULL && lpwHost[0] != L'\0') {
        PgrepRemote(lpwPattern, lpwHost);
    } else {
        Pgrep(lpwPattern);
    }
    return;
}
