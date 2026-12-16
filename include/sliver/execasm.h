/* sliver/execasm.h - in-process .NET assembly execution (go-clr equivalent).
 *
 * Request: InvokeInProcExecuteAssemblyReq { Data(1) raw assembly, Arguments(2) repeated,
 * Runtime(3), AmsiBypass(4), EtwBypass(5) }. Unlike the out-of-process path the server does
 * NOT run Donut: Data is the managed assembly itself.
 */
#ifndef SLIVER_EXECASM_H
#define SLIVER_EXECASM_H

#include <stddef.h>

#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Runs the .NET assembly inside the implant process.
 * On success returns 0 and `captured` carries stdout + "\n" + stderr (reference
 * format). On failure returns -1 and `err` carries a plain-text message. */
int sliver_inproc_assembly_run(const unsigned char *data, size_t len, const char *const *args,
                               size_t argc, const char *runtime, int amsi_bypass,
                               int etw_bypass, sliver_buf_t *captured, sliver_buf_t *err);

#ifdef __cplusplus
}
#endif

#endif
