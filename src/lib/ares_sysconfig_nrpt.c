/* MIT License
 *
 * Copyright (c) 2026 The c-ares project and its contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ares_private.h"

/* NRPT distinguishes .suffix rules from fully qualified host names.
 * Empty server lists are exclusions which select the adapter defaults.
 * Keep the translation independent of COM for unit testing. */
ares_status_t ares_nrpt_add_rule(ares_llist_t **routes, ares_llist_t **root,
                                 ares_llist_t *defaults, ares_llist_t *ips,
                                 const char *name)
{
  ares_llist_t *source = ips ? ips : defaults;
  if (ares_streq(name, ".")) {
    if (*root != NULL) {
      return ARES_EBADSTR;
    }
    return ares_sconfig_copy_route(root, source, NULL, ARES_FALSE);
  }
  if (name[0] == '.') {
    return ares_sconfig_copy_route(routes, source, name + 1, ARES_FALSE);
  }
  /* A flat prefix or an address range needs different matching semantics. */
  if (strchr(name, '.') == NULL || strchr(name, '/') != NULL) {
    return ARES_ENOTIMP;
  }
  return ares_sconfig_copy_route(routes, source, name, ARES_TRUE);
}

#if defined(CARES_USE_NRPT)
#  ifndef COBJMACROS
#    define COBJMACROS
#  endif
#  include <wbemidl.h>
#  include <oleauto.h>

/* Windows SDK headers hide this flag when WINVER targets pre-Vista. */
#  ifndef WC_ERR_INVALID_CHARS
#    define WC_ERR_INVALID_CHARS 0x00000080
#  endif

/* Use PS_DnsClientNrptPolicy.Get(Effective=TRUE), the provider behind
 * Get-DnsClientNrptPolicy -Effective. Reading the local registry alone
 * would miss precedence and exclusions from Group Policy. */
static ares_status_t nrpt_query(IWbemClassObject **output)
{
  IWbemLocator     *locator  = NULL;
  IWbemServices    *services = NULL;
  IWbemClassObject *cls = NULL, *signature = NULL, *args = NULL;
  IWbemCallResult  *result = NULL;
  BSTR              path   = SysAllocString(L"ROOT\\Microsoft\\Windows\\DNS");
  BSTR              name   = SysAllocString(L"PS_DnsClientNrptPolicy");
  BSTR              method = SysAllocString(L"Get");
  VARIANT           value;
  HRESULT           hr;
  ares_status_t     status = ARES_ESERVFAIL;

  *output = NULL;
  if (!path || !name || !method) {
    status = ARES_ENOMEM;
    goto done;
  }
  hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                        &IID_IWbemLocator, (void **)&locator);
  if (FAILED(hr)) {
    status = ARES_ENOTIMP;
    goto done;
  }
  hr = IWbemLocator_ConnectServer(locator, path, NULL, NULL, NULL,
                                  WBEM_FLAG_CONNECT_USE_MAX_WAIT, NULL, NULL,
                                  &services);
  if (FAILED(hr)) {
    goto done;
  }
  hr = CoSetProxyBlanket((IUnknown *)services, RPC_C_AUTHN_WINNT,
                         RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL,
                         RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
  if (FAILED(hr)) {
    goto done;
  }
  if (FAILED(IWbemServices_GetObject(services, name, 0, NULL, &cls, NULL)) ||
      FAILED(IWbemClassObject_GetMethod(cls, method, 0, &signature, NULL)) ||
      signature == NULL) {
    status = ARES_ENOTIMP;
    goto done;
  }
  if (FAILED(IWbemClassObject_SpawnInstance(signature, 0, &args))) {
    goto done;
  }
  VariantInit(&value);
  V_VT(&value)   = VT_BOOL;
  V_BOOL(&value) = VARIANT_TRUE;
  if (FAILED(IWbemClassObject_Put(args, L"Effective", 0, &value, 0))) {
    goto done;
  }
  hr = IWbemServices_ExecMethod(services, name, method,
                                WBEM_FLAG_RETURN_IMMEDIATELY, NULL, args, NULL,
                                &result);
  if (FAILED(hr) || result == NULL) {
    goto done;
  }
  hr = IWbemCallResult_GetResultObject(result, 5000, output);
  if (hr == WBEM_S_TIMEDOUT) {
    status = ARES_ETIMEOUT;
  } else if (hr == S_OK) {
    /* An empty effective policy completes successfully without an output
     * object. Check the method status before accepting that case. */
    LONG method_status = 0;
    if (IWbemCallResult_GetCallStatus(result, 0, &method_status) == S_OK &&
        method_status == 0) {
      status = ARES_SUCCESS;
    }
  }

done:
  if (result) {
    IWbemCallResult_Release(result);
  }
  if (args) {
    IWbemClassObject_Release(args);
  }
  if (signature) {
    IWbemClassObject_Release(signature);
  }
  if (cls) {
    IWbemClassObject_Release(cls);
  }
  if (services) {
    IWbemServices_Release(services);
  }
  if (locator) {
    IWbemLocator_Release(locator);
  }
  SysFreeString(method);
  SysFreeString(name);
  SysFreeString(path);
  return status;
}

static ares_status_t nrpt_utf8(BSTR bstr, char **out)
{
  int n;
  *out = NULL;
  if (bstr == NULL || !SysStringLen(bstr) || SysStringLen(bstr) > 1024 ||
      SysStringLen(bstr) != (UINT)lstrlenW(bstr)) {
    return ARES_EBADSTR;
  }
  n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, bstr, -1, NULL, 0,
                          NULL, NULL);
  if (n <= 0) {
    return ARES_EBADSTR;
  }
  *out = ares_malloc((size_t)n);
  if (*out == NULL) {
    return ARES_ENOMEM;
  }
  if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, bstr, -1, *out, n,
                           NULL, NULL)) {
    ares_free(*out);
    *out = NULL;
    return ARES_EBADSTR;
  }
  return ARES_SUCCESS;
}

/* SAFEARRAYs can start at an arbitrary signed index. */
static ares_status_t nrpt_array(const VARIANT *v, VARTYPE type, LONG *first,
                                LONG *last)
{
  *first = 0;
  *last  = -1;
  if (V_VT(v) == VT_NULL || V_VT(v) == VT_EMPTY) {
    return ARES_SUCCESS;
  }
  if (V_VT(v) != (VT_ARRAY | type) || V_ARRAY(v) == NULL ||
      SafeArrayGetDim(V_ARRAY(v)) != 1 ||
      FAILED(SafeArrayGetLBound(V_ARRAY(v), 1, first)) ||
      FAILED(SafeArrayGetUBound(V_ARRAY(v), 1, last)) || *last == LONG_MAX) {
    return ARES_EBADSTR;
  }
  return ARES_SUCCESS;
}

static ares_status_t nrpt_addresses(const ares_channel_t *channel,
                                    const VARIANT *servers, ares_llist_t **list)
{
  LONG          i, last;
  ares_status_t status = nrpt_array(servers, VT_BSTR, &i, &last);
  if (status != ARES_SUCCESS) {
    return status;
  }
  for (; i <= last; i++) {
    BSTR             bstr = NULL;
    char            *ip   = NULL;
    struct ares_addr addr;
    size_t           len;
    size_t           count = ares_llist_len(*list);

    if (FAILED(SafeArrayGetElement(V_ARRAY(servers), &i, &bstr))) {
      return ARES_EBADSTR;
    }
    status = nrpt_utf8(bstr, &ip);
    SysFreeString(bstr);
    if (status != ARES_SUCCESS) {
      return status;
    }
    addr.family = AF_UNSPEC;
    if (ares_dns_pton(ip, &addr, &len) == NULL) {
      ares_free(ip);
      return ARES_EBADSTR;
    }
    ares_free(ip);
    status = ares_sconfig_append(channel, list, &addr, 0, 0, NULL, NULL);
    if (status != ARES_SUCCESS || ares_llist_len(*list) == count) {
      return status == ARES_SUCCESS ? ARES_EBADSTR : status;
    }
  }
  return ARES_SUCCESS;
}

static ares_status_t nrpt_read_rule(const ares_channel_t *channel,
                                    IWbemClassObject     *obj,
                                    ares_llist_t         *defaults,
                                    ares_llist_t **routes, ares_llist_t **root)
{
  static const WCHAR * const unsupported[] = {
    L"DirectAccessEnabled", L"DnsSecValidationRequired",
    L"DnsSecQueryIPsecRequired", L"DirectAccessQueryIPsecRequired"
  };
  VARIANT       name, servers, required;
  char         *domain = NULL;
  ares_llist_t *ips    = NULL;
  size_t        i;
  ares_status_t status = ARES_EBADSTR;
  VariantInit(&name);
  VariantInit(&servers);
  VariantInit(&required);

  /* Plain DNS cannot enforce DNSSEC, IPsec or DirectAccess policy. */
  for (i = 0; i < sizeof(unsupported) / sizeof(*unsupported); i++) {
    if (FAILED(IWbemClassObject_Get(obj, unsupported[i], 0, &required, NULL,
                                    NULL))) {
      goto done;
    }
    if (V_VT(&required) != VT_NULL && V_VT(&required) != VT_EMPTY &&
        (V_VT(&required) != VT_BOOL || V_BOOL(&required) != VARIANT_FALSE)) {
      status = ARES_ENOTIMP;
      goto done;
    }
    VariantClear(&required);
  }
  if (FAILED(IWbemClassObject_Get(obj, L"Namespace", 0, &name, NULL, NULL)) ||
      V_VT(&name) != VT_BSTR ||
      FAILED(
        IWbemClassObject_Get(obj, L"NameServers", 0, &servers, NULL, NULL))) {
    goto done;
  }
  status = nrpt_utf8(V_BSTR(&name), &domain);
  if (status == ARES_SUCCESS) {
    status = nrpt_addresses(channel, &servers, &ips);
  }
  if (status == ARES_SUCCESS) {
    status = ares_nrpt_add_rule(routes, root, defaults, ips, domain);
  }

done:
  ares_llist_destroy(ips);
  ares_free(domain);
  VariantClear(&required);
  VariantClear(&servers);
  VariantClear(&name);
  return status;
}

static ares_status_t nrpt_policy(const ares_channel_t *channel,
                                 ares_sysconfig_t     *config,
                                 IWbemClassObject     *output)
{
  VARIANT       result, rows;
  ares_llist_t *root = NULL, *routes = NULL;
  LONG          i, last;
  ares_status_t status = ARES_ESERVFAIL;

  VariantInit(&result);
  VariantInit(&rows);
  if (FAILED(
        IWbemClassObject_Get(output, L"ReturnValue", 0, &result, NULL, NULL)) ||
      (V_VT(&result) != VT_NULL && V_VT(&result) != VT_EMPTY &&
       (V_VT(&result) != VT_I4 || V_I4(&result) != 0)) ||
      FAILED(
        IWbemClassObject_Get(output, L"cmdletOutput", 0, &rows, NULL, NULL))) {
    goto done;
  }
  status = nrpt_array(&rows, VT_UNKNOWN, &i, &last);
  if (status != ARES_SUCCESS || i > last) {
    goto done;
  }
  for (; i <= last; i++) {
    IUnknown         *unk = NULL;
    IWbemClassObject *obj = NULL;
    HRESULT           hr;

    if (FAILED(SafeArrayGetElement(V_ARRAY(&rows), &i, &unk)) || !unk) {
      status = ARES_EBADSTR;
      goto done;
    }
    hr = unk->lpVtbl->QueryInterface(unk, &IID_IWbemClassObject, (void **)&obj);
    unk->lpVtbl->Release(unk);
    if (FAILED(hr)) {
      status = ARES_EBADSTR;
      goto done;
    }
    status = nrpt_read_rule(channel, obj, config->sconfig, &routes, &root);
    IWbemClassObject_Release(obj);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }
  if (root || config->sconfig) {
    status = ares_sconfig_copy_route(&routes, root ? root : config->sconfig,
                                     NULL, ARES_FALSE);
  }
  if (status == ARES_SUCCESS) {
    ares_llist_destroy(config->sconfig);
    config->sconfig = routes;
    routes          = NULL;
  }
done:
  ares_llist_destroy(routes);
  ares_llist_destroy(root);
  VariantClear(&rows);
  VariantClear(&result);
  return status;
}

ares_status_t ares_sysconfig_nrpt(const ares_channel_t *channel,
                                  ares_sysconfig_t     *config)
{
  IWbemClassObject *output = NULL;
  ares_status_t     status;
  HRESULT           hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
  /* An STA caller already owns its apartment. Never change process-wide
   * COM security or balance another caller's CoInitializeEx. */
  if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
    return ARES_ESERVFAIL;
  }
  status = nrpt_query(&output);
  if (status == ARES_SUCCESS && output != NULL) {
    status = nrpt_policy(channel, config, output);
  }
  if (output) {
    IWbemClassObject_Release(output);
  }
  if (SUCCEEDED(hr)) {
    CoUninitialize();
  }
  return status;
}
#endif
