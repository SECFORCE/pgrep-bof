#pragma once

#include <windows.h>
#include <oleauto.h>
#include <wbemidl.h>

typedef struct _WMI {
	IWbemServices* pWbemServices;
	IWbemLocator* pWbemLocator;
	IEnumWbemClassObject* pEnumerator;
	BSTR bstrLanguage;
	BSTR bstrQuery;
} WMI;

HRESULT Wmi_Initialize(WMI* pWmi);
HRESULT Wmi_Connect(WMI* pWmi, LPCWSTR lpwResource);
HRESULT Wmi_Query(WMI* pWmi, LPCWSTR lpwQuery);
HRESULT Wmi_Next(WMI* pWmi, IWbemClassObject** ppObj);
void Wmi_Finalize(WMI* pWmi);
