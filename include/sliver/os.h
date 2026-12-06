/* sliver/os.h - the per-OS standard headers a portable translation unit needs (v0.28 W1).
 *
 * dispatch.c used to spell this out with an #if, which made the RPC layer look platform-aware for a
 * reason that has nothing to do with RPC. One portability header keeps that detail in one place.
 */
#ifndef SLIVER_OS_H
#define SLIVER_OS_H

#if defined(_WIN32)
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif

#endif
