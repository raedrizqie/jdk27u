//
// Copyright (c) 2027, Oracle and/or its affiliates. All rights reserved.
// DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
//
// This code is free software; you can redistribute it and/or modify it
// under the terms of the GNU General Public License version 2 only, as
// published by the Free Software Foundation.
//
// This code is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
// FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
// version 2 for more details (a copy is included in the LICENSE file that
// accompanied this code).
//

#if defined(__MINGW32__) && !defined(__clang__)

#include <windows.h>
#include <stdint.h>

extern "C" {
  extern char SafeFetch32_fault_ip[];
  extern char SafeFetch32_recover_ip[];
  extern char SafeFetchN_fault_ip[];
  extern char SafeFetchN_recover_ip[];
}

static LONG CALLBACK SafeFetchVehHandler(PEXCEPTION_POINTERS ExceptionInfo) {
  if (ExceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
    PCONTEXT ctx = ExceptionInfo->ContextRecord;
#if defined(__x86_64__)
    if (ctx->Rip == (DWORD64)SafeFetch32_fault_ip) {
      ctx->Rip = (DWORD64)SafeFetch32_recover_ip;
      return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (ctx->Rip == (DWORD64)SafeFetchN_fault_ip) {
      ctx->Rip = (DWORD64)SafeFetchN_recover_ip;
      return EXCEPTION_CONTINUE_EXECUTION;
    }
#elif defined(__aarch64__)
    if (ctx->Pc == (DWORD64)SafeFetch32_fault_ip) {
      ctx->Pc = (DWORD64)SafeFetch32_recover_ip;
      return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (ctx->Pc == (DWORD64)SafeFetchN_fault_ip) {
      ctx->Pc = (DWORD64)SafeFetchN_recover_ip;
      return EXCEPTION_CONTINUE_EXECUTION;
    }
#endif
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

// Register the SafeFetch VEH at static initialization time before HotSpot runs SafeFetch
static struct SafeFetchVehRegistrar {
  SafeFetchVehRegistrar() {
    AddVectoredExceptionHandler(1, SafeFetchVehHandler);
  }
} s_safefetch_veh_registrar;

int SafeFetch32_impl(int* adr, int errValue) {
  int result = errValue;
#if defined(__x86_64__)
  asm volatile (
    "SafeFetch32_fault_ip:\n\t"
    "movl (%[adr]), %[res]\n\t"
    "SafeFetch32_recover_ip:\n\t"
    : [res] "+r" (result)
    : [adr] "r" (adr)
    : "memory"
  );
#elif defined(__aarch64__)
  asm volatile (
    "SafeFetch32_fault_ip:\n\t"
    "ldr %w[res], [%[adr]]\n\t"
    "SafeFetch32_recover_ip:\n\t"
    : [res] "+r" (result)
    : [adr] "r" (adr)
    : "memory"
  );
#endif
  return result;
}

intptr_t SafeFetchN_impl(intptr_t* adr, intptr_t errValue) {
  intptr_t result = errValue;
#if defined(__x86_64__)
  asm volatile (
    "SafeFetchN_fault_ip:\n\t"
    "movq (%[adr]), %[res]\n\t"
    "SafeFetchN_recover_ip:\n\t"
    : [res] "+r" (result)
    : [adr] "r" (adr)
    : "memory"
  );
#elif defined(__aarch64__)
  asm volatile (
    "SafeFetchN_fault_ip:\n\t"
    "ldr %[res], [%[adr]]\n\t"
    "SafeFetchN_recover_ip:\n\t"
    : [res] "+r" (result)
    : [adr] "r" (adr)
    : "memory"
  );
#endif
  return result;
}

#endif // defined(__MINGW32__) && !defined(__clang__)
