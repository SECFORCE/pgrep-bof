#include <windows.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <wbemidl.h>

// beacon.h is included by pgrep.c before this file and has no include guard
#include "pgrep.h"
#include "wmi.h"

#define WMI_QUERY_LANGUAGE	L"WQL"

HRESULT Wmi_Initialize(WMI* pWmi)
{
	HRESULT hr = S_OK;

	pWmi->pWbemServices = NULL;
	pWmi->pWbemLocator  = NULL;
	pWmi->pEnumerator   = NULL;
	pWmi->bstrLanguage  = NULL;
	pWmi->bstrQuery     = NULL;

	pWmi->bstrLanguage = OLEAUT32$SysAllocString(WMI_QUERY_LANGUAGE);

	// Initialize COM
	hr = OLE32$CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
	if (hr == RPC_E_CHANGED_MODE) {
		hr = S_OK;
	} else if (FAILED(hr)) {
		BeaconPrintf(CALLBACK_ERROR, "OLE32$CoInitializeEx failed: 0x%08lx\n", hr);
		goto fail;
	}

	// Best effort: failure here does not necessarily mean impersonation will fail
	hr = OLE32$CoInitializeSecurity(
		NULL,
		-1,
		NULL,
		NULL,
		RPC_C_AUTHN_LEVEL_DEFAULT,
		RPC_C_IMP_LEVEL_IMPERSONATE,
		NULL,
		EOAC_DYNAMIC_CLOAKING,
		NULL);
	if (FAILED(hr)) {
		BeaconPrintf(CALLBACK_ERROR, "OLE32$CoInitializeSecurity failed: 0x%08lx\n", hr);
	}

	hr = S_OK;

fail:
	return hr;
}

HRESULT Wmi_Connect(WMI* pWmi, LPCWSTR lpwResource)
{
	HRESULT hr = S_OK;
	CLSID clsid_WbemLocator = { 0x4590F811, 0x1D3A, 0x11D0, {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24} };
	IID   iid_IWbemLocator  = { 0xDC12A687, 0x737F, 0x11CF, {0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24} };
	BSTR bstrNetworkResource = OLEAUT32$SysAllocString(lpwResource);

	// Obtain the initial locator to Windows Management on the target computer
	hr = OLE32$CoCreateInstance(
		&clsid_WbemLocator,
		NULL,
		CLSCTX_ALL,
		&iid_IWbemLocator,
		(LPVOID*)&(pWmi->pWbemLocator));
	if (FAILED(hr)) {
		BeaconPrintf(CALLBACK_ERROR, "OLE32$CoCreateInstance failed: 0x%08lx\n", hr);
		goto fail;
	}

	// Connect to the WMI namespace with the current user (NULL credentials)
	hr = pWmi->pWbemLocator->lpVtbl->ConnectServer(
		pWmi->pWbemLocator,
		bstrNetworkResource,
		NULL,
		NULL,
		NULL,
		0,
		NULL,
		NULL,
		&(pWmi->pWbemServices));
	if (FAILED(hr)) {
		BeaconPrintf(CALLBACK_ERROR, "ConnectServer to %ls failed: 0x%08lx\n", bstrNetworkResource, hr);
		goto fail;
	}

	// Set the IWbemServices proxy so that impersonation of the user (client) occurs
	hr = OLE32$CoSetProxyBlanket(
		(IUnknown*)(pWmi->pWbemServices),
		RPC_C_AUTHN_WINNT,
		RPC_C_AUTHZ_NONE,
		NULL,
		RPC_C_AUTHN_LEVEL_DEFAULT,
		RPC_C_IMP_LEVEL_IMPERSONATE,
		NULL,
		EOAC_DYNAMIC_CLOAKING);
	if (FAILED(hr)) {
		BeaconPrintf(CALLBACK_ERROR, "OLE32$CoSetProxyBlanket failed: 0x%08lx\n", hr);
		goto fail;
	}

	hr = S_OK;

fail:
	if (bstrNetworkResource) {
		OLEAUT32$SysFreeString(bstrNetworkResource);
	}
	return hr;
}

HRESULT Wmi_Query(WMI* pWmi, LPCWSTR lpwQuery)
{
	HRESULT hr;

	// Free any previous query
	if (pWmi->bstrQuery) {
		OLEAUT32$SysFreeString(pWmi->bstrQuery);
		pWmi->bstrQuery = NULL;
	}

	// Free any previous results
	if (pWmi->pEnumerator) {
		pWmi->pEnumerator->lpVtbl->Release(pWmi->pEnumerator);
		pWmi->pEnumerator = NULL;
	}

	pWmi->bstrQuery = OLEAUT32$SysAllocString(lpwQuery);

	// Use the IWbemServices pointer to make requests of WMI
	hr = pWmi->pWbemServices->lpVtbl->ExecQuery(
		pWmi->pWbemServices,
		pWmi->bstrLanguage,
		pWmi->bstrQuery,
		WBEM_FLAG_BIDIRECTIONAL,
		NULL,
		&(pWmi->pEnumerator));
	if (FAILED(hr)) {
		BeaconPrintf(CALLBACK_ERROR, "ExecQuery failed: 0x%08lx\n", hr);
	}

	return hr;
}

// Returns S_OK when an object was retrieved, S_FALSE when the enumeration is done
HRESULT Wmi_Next(WMI* pWmi, IWbemClassObject** ppObj)
{
	HRESULT hr;
	ULONG ulCount = 0;

	*ppObj = NULL;
	hr = pWmi->pEnumerator->lpVtbl->Next(pWmi->pEnumerator, WBEM_INFINITE, 1, ppObj, &ulCount);
	if (hr == S_OK && ulCount > 0 && *ppObj != NULL) {
		return S_OK;
	}
	return S_FALSE;
}

void Wmi_Finalize(WMI* pWmi)
{
	if (pWmi->pEnumerator) {
		pWmi->pEnumerator->lpVtbl->Release(pWmi->pEnumerator);
		pWmi->pEnumerator = NULL;
	}
	if (pWmi->pWbemServices) {
		pWmi->pWbemServices->lpVtbl->Release(pWmi->pWbemServices);
		pWmi->pWbemServices = NULL;
	}
	if (pWmi->pWbemLocator) {
		pWmi->pWbemLocator->lpVtbl->Release(pWmi->pWbemLocator);
		pWmi->pWbemLocator = NULL;
	}
	if (pWmi->bstrLanguage) {
		OLEAUT32$SysFreeString(pWmi->bstrLanguage);
		pWmi->bstrLanguage = NULL;
	}
	if (pWmi->bstrQuery) {
		OLEAUT32$SysFreeString(pWmi->bstrQuery);
		pWmi->bstrQuery = NULL;
	}

	OLE32$CoUninitialize();
}
