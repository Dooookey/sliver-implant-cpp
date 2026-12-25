/* sliver/proto.h - minimal protobuf runtime and the Sliver messages the
 * implant needs first (Envelope, Register, Ping).
 *
 * Only the proto3 subset Sliver uses: varint, length delimited, fixed 32/64 if
 * ever needed. Unknown fields are skipped, so a newer server cannot break the
 * implant.
 */
#ifndef SLIVER_PROTO_H
#define SLIVER_PROTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- growable output buffer -------------------------------------------- */
typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
  int failed;
} sliver_buf_t;

void sliver_buf_init(sliver_buf_t *b);
void sliver_buf_free(sliver_buf_t *b);
/* Appends raw bytes (no protobuf tag). */
int sliver_buf_append(sliver_buf_t *b, const void *data, size_t len);
int sliver_buf_put_varint(sliver_buf_t *b, uint64_t value);
int sliver_buf_put_tag(sliver_buf_t *b, uint32_t field, uint32_t wire_type);
int sliver_buf_put_bytes(sliver_buf_t *b, uint32_t field, const void *data, size_t len);
int sliver_buf_put_string(sliver_buf_t *b, uint32_t field, const char *s);
int sliver_buf_put_uint64(sliver_buf_t *b, uint32_t field, uint64_t value);
int sliver_buf_put_uint32(sliver_buf_t *b, uint32_t field, uint32_t value);
int sliver_buf_put_int64(sliver_buf_t *b, uint32_t field, int64_t value);
int sliver_buf_put_int32(sliver_buf_t *b, uint32_t field, int32_t value);
int sliver_buf_put_bool(sliver_buf_t *b, uint32_t field, int value);

/* --- input reader ------------------------------------------------------ */
typedef struct {
  const uint8_t *data;
  size_t len;
  size_t pos;
  int failed;
} sliver_reader_t;

void sliver_reader_init(sliver_reader_t *r, const void *data, size_t len);
int sliver_reader_next(sliver_reader_t *r, uint32_t *field, uint32_t *wire_type);
int sliver_reader_varint(sliver_reader_t *r, uint64_t *value);
int sliver_reader_bytes(sliver_reader_t *r, const uint8_t **data, size_t *len);
/* Copies a length delimited field into out (NUL terminated when cap allows). */
int sliver_reader_string(sliver_reader_t *r, char *out, size_t cap);
int sliver_reader_skip(sliver_reader_t *r, uint32_t wire_type);

/* --- Envelope ---------------------------------------------------------- */
typedef struct {
  int64_t id;
  uint32_t type;
  const uint8_t *data;
  size_t data_len;
  int unknown_message_type;
} sliver_envelope_t;

int sliver_envelope_encode(sliver_buf_t *out, int64_t id, uint32_t type,
                           const void *data, size_t data_len);
int sliver_envelope_decode(const void *data, size_t len, sliver_envelope_t *out);

/* --- Register ---------------------------------------------------------- */
#define SLIVER_REGISTER_MAX_STR 128

typedef struct {
  char name[SLIVER_REGISTER_MAX_STR];
  char hostname[SLIVER_REGISTER_MAX_STR];
  char uuid[SLIVER_REGISTER_MAX_STR];
  char username[SLIVER_REGISTER_MAX_STR];
  char uid[SLIVER_REGISTER_MAX_STR];
  char gid[SLIVER_REGISTER_MAX_STR];
  char os[16];
  char arch[16];
  int32_t pid;
  char filename[512];
  char active_c2[256];
  char version[32];
  int64_t reconnect_interval;
  char proxy_url[256];
  char config_id[64];
  int64_t peer_id;
  char locale[32];
  uint64_t capabilities;
} sliver_register_t;

int sliver_register_encode(sliver_buf_t *out, const sliver_register_t *reg);
int sliver_register_decode(const void *data, size_t len, sliver_register_t *out);

/* --- Ping -------------------------------------------------------------- */
int sliver_ping_encode(sliver_buf_t *out, int32_t nonce);
int sliver_ping_decode_nonce(const void *data, size_t len, int32_t *nonce);

/* --- Ls / LsReq (P1.1) -------------------------------------------------- */
#define SLIVER_FILE_MAX_NAME 256
#define SLIVER_FILE_MAX_LINK 256

typedef struct {
  char name[SLIVER_FILE_MAX_NAME];
  int is_dir;
  int64_t size;
  int64_t mtime;
  char mode[16];
  char link[SLIVER_FILE_MAX_LINK];
  char uid[32];
  char gid[32];
} sliver_file_info_t;

/* LsReq.Path (field 1); missing path yields an empty string. */
int sliver_ls_req_decode(const void *data, size_t len, char *path, size_t cap);
/* Ls{Path=1, Exists=2, Files=3, Response=9}. An empty commonpb.Response is
 * always emitted so the client's GetResponse() is non-nil. */
int sliver_ls_encode(sliver_buf_t *out, const char *path, int exists, const char *timezone,
                     int32_t timezone_offset, const sliver_file_info_t *files, size_t count,
                     const char *err);
/* Pwd{Path=1, Response=9}. */
int sliver_pwd_encode(sliver_buf_t *out, const char *path, const char *err);
/* PwdReq has no fields of interest; it only carries commonpb.Request (field 9).
 * Copies that nested blob when present. */
int sliver_request_field(const void *data, size_t len, const uint8_t **out, size_t *out_len);

/* --- Cd / Rm / Mkdir --------------------------------------------------- */
typedef struct {
  char path[1024];
  int recursive;
  int force;
} sliver_path_req_t;

/* CdReq{Path=1}, RmReq{Path=1,Recursive=2,Force=3}, MkdirReq{Path=1}. */
int sliver_path_req_decode(const void *data, size_t len, sliver_path_req_t *out);
/* Rm/Mkdir response: {Path=1, Response=9}. */
int sliver_path_resp_encode(sliver_buf_t *out, const char *path, const char *err);

/* --- Ps / Terminate ---------------------------------------------------- */
typedef struct {
  int32_t pid;
  int32_t ppid;
  const char *exe;
  const char *owner;
  int32_t session_id;
  const char *cmdline;
  const char *arch;
} sliver_proc_info_t;

/* Ps{Processes=1 repeated commonpb.Process, Response=9}. */
int sliver_ps_encode(sliver_buf_t *out, const sliver_proc_info_t *procs, size_t count,
                     const char *err);
/* TerminateReq{Pid=1, Force=2}. */
int sliver_terminate_req_decode(const void *data, size_t len, int32_t *pid, int *force);
/* Terminate{Pid=1, Response=9}. */
int sliver_terminate_encode(sliver_buf_t *out, int32_t pid, const char *err);

/* --- Env --------------------------------------------------------------- */
typedef struct {
  const char *key;
  const char *value;
} sliver_env_pair_t;

/* EnvInfo{Variables=1 repeated commonpb.EnvVar{Key=1,Value=2}, Response=9}. */
int sliver_env_encode(sliver_buf_t *out, const sliver_env_pair_t *vars, size_t count,
                      const char *err);
/* CurrentTokenOwner{Output=1, Response=9}. */
 /* Response{Err=9} only: used by handlers whose reply has no payload. */
int sliver_empty_response_encode(sliver_buf_t *out, const char *err);
/* WASM extension RPC family (wasm command). RegisterWasmExtension/DeregisterWasmExtension share
 * the response message {Response=9}. */
int sliver_wasm_extension_response_encode(sliver_buf_t *out, const char *err);
/* ListWasmExtensions{Names=1 repeated string, Response=9}. */
int sliver_list_wasm_extensions_encode(sliver_buf_t *out, const char *const *names,
                                       size_t count, const char *err);
/* ExecWasmExtension{Stdout=1, Stderr=2, ExitCode=3, Response=9}. */
int sliver_exec_wasm_extension_encode(sliver_buf_t *out, const uint8_t *out_data, size_t out_len,
                                      const uint8_t *err_data, size_t err_len,
                                      uint32_t exit_code, const char *err);
/* Screenshot{Data=1, Response=9}. */
int sliver_screenshot_encode(sliver_buf_t *out, const uint8_t *data, size_t len, const char *err);
/* --- grep --------------------------------------------------------------- */
typedef struct {
  int64_t line_number;
  const char *line;
  /* Match offsets inside `line` for GrepLinePosition{Start=1,End=2}; the console renders the row text
   * from Positions, so an empty Positions list shows the line number with no text at all. -1 = none. */
  int32_t match_start;
  int32_t match_end;
  const char *before[3];
  int before_count;
  const char *after[3];
  int after_count;
  /* All match spans on the line (Go FindAllStringIndex). When position_count > 0 these supersede
   * the single match_start/match_end pair; the grep handler fills them, older callers leave the
   * pointer NULL and keep using the single pair. */
  const int32_t *positions_start;
  const int32_t *positions_end;
  int position_count;
} sliver_grep_hit_t;

/* One file of a multi-file grep result: the map value of Grep.Results (file -> results). */
typedef struct {
  const sliver_grep_hit_t *hits;
  int count;
  int is_binary;
} sliver_grep_file_result_t;

int sliver_grep_req_decode(const void *data, size_t len, char *pattern, size_t pattern_cap,
                           char *path, size_t path_cap, int *recursive, int *before, int *after);
int sliver_grep_encode(sliver_buf_t *out, const char *abs_path, const char *file,
                       const sliver_grep_hit_t *hits, int count, const char *err);
/* Grep with several files (Go: map<string, GrepResultsForFile>). `files[i]` is the map key. */
int sliver_grep_encode_files(sliver_buf_t *out, const char *abs_path,
                             const char *const *files, const sliver_grep_file_result_t *results,
                             size_t file_count, const char *err);
int sliver_current_token_owner_encode(sliver_buf_t *out, const char *who);


/* --- Cp / Mv / Chmod / Chtimes ----------------------------------------- */
/* CpReq/MvReq{Src=1, Dst=2}. */
int sliver_src_dst_decode(const void *data, size_t len, char *src, size_t src_cap, char *dst,
                          size_t dst_cap);
/* Cp{Src=1,Dst=2,BytesWritten=3,Response=9}. */
int sliver_cp_encode(sliver_buf_t *out, const char *src, const char *dst, int64_t written,
                     const char *err);
/* Mv{Src=1,Dst=2,Response=9}. */
int sliver_mv_encode(sliver_buf_t *out, const char *src, const char *dst, const char *err);
/* ChmodReq{Path=1,FileMode=2,Recursive=3}. */
int sliver_chmod_req_decode(const void *data, size_t len, char *path, size_t path_cap,
                            char *mode, size_t mode_cap, int *recursive);
/* ChtimesReq{Path=1,ATime=2,MTime=3}. */
int sliver_chtimes_req_decode(const void *data, size_t len, char *path, size_t path_cap,
                              int64_t *atime, int64_t *mtime);

/* --- Download / Upload -------------------------------------------------- */
/* Largest single-file response: the signed frame is capped at 8 MiB
 * (SLIVER_FRAME_MAX_ENVELOPE), so a download that must fit in one envelope
 * stays below it. */
/* One Download response must fit inside one envelope (SLIVER_FRAME_MAX_ENVELOPE = 256 MiB). Above
 * this the download is *refused* with the size and the limit; it is never silently truncated. */
#define SLIVER_DOWNLOAD_MAX_BYTES (192 * 1024 * 1024)
/* Upper bound for a decoded Upload payload. The request envelope itself is capped, so a gzip
 * body can only expand so far; the limit exists to stop a crafted stream (a few KiB of
 * deflate) from turning into an unbounded allocation inside the implant. */
/* Ceiling for one decompressed upload slice. The console sends 190 MiB slices by default, so a
 * 64 MiB cap made every chunked upload fail with "truncated or not gzip" - the decompressor reports
 * the cap as a decode error. Keep it in step with SLIVER_FRAME_MAX_ENVELOPE. */
#define SLIVER_UPLOAD_MAX_BYTES (256 * 1024 * 1024)

typedef struct {
  char path[1024];
  int64_t start;
  int64_t stop;
  int64_t max_bytes;
  int64_t max_lines;
  int recursive;
  int restricted_to_file;
} sliver_download_req_t;

typedef struct {
  char path[1024];
  const void *data;
  size_t data_len;
  int overwrite;
  int is_directory;
  char file_name[256];
  char encoder[32];
  /* Our extension: UploadReq field 8. A chunked upload sends the first slice with Overwrite and the
   * rest with Append so the implant keeps appending instead of failing on "already exists". */
  int append;
} sliver_upload_req_t;

/* DownloadReq{Path=1,Start=2,Stop=3,Recurse=4,MaxBytes=5,MaxLines=6}. */
int sliver_download_req_decode(const void *data, size_t len, sliver_download_req_t *out);
/* Download{Path=1,Encoder=2,Exists=3,Start=4,Stop=5,Data=6,IsDir=7,Response=9}. */
/* Download{Path=1, Encoder=2, Exists=3, Start=4, Stop=5, Data=6, IsDir=7,
 * ReadFiles=8, Response=9, UnreadableFiles=10}. The operator client refuses to
 * save anything when ReadFiles is 0 (client/command/filesystem/download.go), so
 * a successful single-file read must report it. */
int sliver_download_encode(sliver_buf_t *out, const char *path, int exists, int64_t start,
                           int64_t stop, const void *data, size_t data_len, int is_dir,
                           int read_files, const char *encoder, int unreadable_files,
                           const char *err);
/* UploadReq{Path=1,Encoder=2,Data=3,IsIOC=4,FileName=5,IsDirectory=6,Overwrite=7}. */
int sliver_upload_req_decode(const void *data, size_t len, sliver_upload_req_t *out);
/* Upload{Path=1,WrittenFiles=2,UnwriteableFiles=3,Response=9}. */
int sliver_upload_encode(sliver_buf_t *out, const char *path, int written, int failed,
                         const char *err);

/* --- Shell / Tunnel ----------------------------------------------------- */
#define SLIVER_SHELL_MAX_PATH 1024

typedef struct {
  char path[SLIVER_SHELL_MAX_PATH];
  int enable_pty;
  uint32_t pid;
  uint32_t rows;
  uint32_t cols;
  uint64_t tunnel_id;
} sliver_shell_req_t;

typedef struct {
  uint32_t rows;
  uint32_t cols;
  uint64_t tunnel_id;
} sliver_shell_resize_req_t;

/* RPortfwd{Port=1, Protocol=2, Host=3, AuthorizationID=4, TunnelID=8}: carried in the
 * Rportfwd (7) field of the first TunnelData frame of a reverse port forward tunnel. */
typedef struct {
  uint32_t port;
  int32_t protocol;
  char host[256];
  char authorization_id[128];
  uint64_t tunnel_id;
} sliver_rportfwd_info_t;

typedef struct {
  const void *data;
  size_t data_len;
  int closed;
  uint64_t sequence;
  uint64_t ack;
  uint64_t tunnel_id;
  /* TunnelData{Resend=5, CreateReverse=6, Rportfwd=7}. */
  int resend;
  int create_reverse;
  int has_rportfwd;
  sliver_rportfwd_info_t rportfwd;
} sliver_tunnel_data_t;

/* ShellReq{Path=1,EnablePTY=2,Pid=3,Rows=4,Cols=5,TunnelID=8}. */
int sliver_shell_req_decode(const void *data, size_t len, sliver_shell_req_t *out);
/* ShellResizeReq{Rows=1,Cols=2,TunnelID=8}: the console sends it on every terminal resize. */
int sliver_shell_resize_req_decode(const void *data, size_t len, sliver_shell_resize_req_t *out);
/* Shell{Path=1,EnablePTY=2,Pid=3,TunnelID=8,Response=9}. */
int sliver_shell_encode(sliver_buf_t *out, const char *path, int pty, uint32_t pid,
                        uint64_t tunnel_id, const char *err);

/* --- Reverse port forwarding (rportfwd, messages 103-107) --------------- */
#define SLIVER_MSG_RPORTFWD_STOP_LISTENER_REQ 103u
#define SLIVER_MSG_RPORTFWD_START_LISTENER_REQ 104u
#define SLIVER_MSG_RPORTFWD_LISTENER 105u
#define SLIVER_MSG_RPORTFWD_LISTENERS 106u
#define SLIVER_MSG_RPORTFWD_LISTENERS_REQ 107u

/* RportFwdStartListenerReq{BindAddress=1, BindPort=2, ForwardPort=3, ForwardAddress=4,
 * KeepAlive=5, AuthorizationID=6, Request=9}. */
typedef struct {
  char bind_address[256];
  uint32_t bind_port;
  uint32_t forward_port;
  char forward_address[256];
  int32_t keep_alive;
  char authorization_id[128];
} sliver_rportfwd_start_req_t;

/* RportFwdStopListenerReq{ID=1, Request=9}. */
typedef struct {
  uint32_t id;
} sliver_rportfwd_stop_req_t;

/* RportFwdListener{ID=1, BindAddress=2, BindPort=3, ForwardAddress=4, ForwardPort=5,
 * AuthorizationID=6, Response=9}. */
typedef struct {
  uint32_t id;
  char bind_address[256];
  uint32_t bind_port;
  char forward_address[256];
  uint32_t forward_port;
  char authorization_id[128];
} sliver_rportfwd_listener_t;

int sliver_rportfwd_start_req_decode(const void *data, size_t len,
                                     sliver_rportfwd_start_req_t *out);
int sliver_rportfwd_stop_req_decode(const void *data, size_t len,
                                    sliver_rportfwd_stop_req_t *out);
int sliver_rportfwd_listener_encode(sliver_buf_t *out, uint32_t id, const char *bind_address,
                                    uint32_t bind_port, const char *forward_address,
                                    uint32_t forward_port, const char *authorization_id,
                                    const char *err);
int sliver_rportfwd_listeners_encode(sliver_buf_t *out,
                                     const sliver_rportfwd_listener_t *listeners, size_t count,
                                     const char *err);
/* First frame of a reverse tunnel: Data + Sequence + CreateReverse(6)=true + Rportfwd(7) +
 * TunnelID(8). */
int sliver_tunnel_data_encode_reverse(sliver_buf_t *out, const void *payload,
                                      size_t payload_len, uint64_t sequence, uint64_t tunnel_id,
                                      const sliver_rportfwd_info_t *rportfwd);
/* Terminal close for a reverse tunnel: Closed=true, Sequence, TunnelID, Rportfwd={} (marker). */
int sliver_tunnel_close_encode_reverse(sliver_buf_t *out, uint64_t terminal_sequence,
                                       uint64_t tunnel_id);

/* TunnelData{Data=1,Closed=2,Sequence=3,Ack=4,TunnelID=8}. */
int sliver_tunnel_data_decode(const void *data, size_t len, sliver_tunnel_data_t *out);
int sliver_tunnel_data_encode(sliver_buf_t *out, const void *payload, size_t payload_len,
                              int closed, uint64_t sequence, uint64_t tunnel_id,
                              uint64_t ack);
/* Close terminal: carried in a MsgTunnelClose envelope, never in a data frame.
 * terminal_sequence is the exclusive prefix of frames we successfully sent. */
int sliver_tunnel_close_encode(sliver_buf_t *out, uint64_t terminal_sequence,
                               uint64_t tunnel_id);
/* Resend request: control frame (does not consume a data sequence). */
int sliver_tunnel_resend_encode(sliver_buf_t *out, uint64_t sequence, uint64_t tunnel_id,
                                uint64_t ack);
#define SLIVER_EXEC_MAX_ARGS 32
#define SLIVER_EXEC_MAX_ENV 32

typedef struct {
  char key[256];
  char value[1024];
} sliver_exec_env_t;

typedef struct {
  char path[1024];
  char args[SLIVER_EXEC_MAX_ARGS][512];
  size_t argc;
  int output;
  int background;
  int env_inherit;
  char stdout_path[1024];
  char stderr_path[1024];
  int32_t ppid;
  sliver_exec_env_t env[SLIVER_EXEC_MAX_ENV];
  size_t env_count;
} sliver_execute_req_t;

/* ExecuteReq{Path=1,Args=2,Output=3,EnvInheritance=6,Env=7,Background=8,PPid=10}. */
int sliver_execute_req_decode(const void *data, size_t len, sliver_execute_req_t *out);
/* Execute{Status=1,Stdout=2,Stderr=3,Pid=4,Response=9}. */
int sliver_execute_encode(sliver_buf_t *out, uint32_t status, const void *stdout_data,
                          size_t stdout_len, const void *stderr_data, size_t stderr_len,
                          uint32_t pid, const char *err);

/* --- message type ids (protobuf/sliverpb/constants.go, append only) ---- */
#define SLIVER_MSG_REGISTER 1u
#define SLIVER_MSG_PING 3u
#define SLIVER_MSG_LS_REQ 5u
#define SLIVER_MSG_LS 6u
#define SLIVER_MSG_CD_REQ 11u
#define SLIVER_MSG_PWD_REQ 12u
#define SLIVER_MSG_PWD 13u
#define SLIVER_MSG_RM_REQ 14u
#define SLIVER_MSG_RM 15u
#define SLIVER_MSG_MKDIR_REQ 16u
#define SLIVER_MSG_MKDIR 17u
#define SLIVER_MSG_PS_REQ 18u
#define SLIVER_MSG_PS 19u
#define SLIVER_MSG_TERMINATE_REQ 45u
#define SLIVER_MSG_TERMINATE 46u
#define SLIVER_MSG_ENV_REQ 66u
#define SLIVER_MSG_ENV 67u
#define SLIVER_MSG_DOWNLOAD_REQ 7u
#define SLIVER_MSG_DOWNLOAD 8u
#define SLIVER_MSG_UPLOAD_REQ 9u
#define SLIVER_MSG_UPLOAD 10u
#define SLIVER_MSG_EXECUTE_REQ 44u
#define SLIVER_MSG_SHELL_REQ 20u
#define SLIVER_MSG_SHELL 21u
#define SLIVER_MSG_TUNNEL_DATA 22u
#define SLIVER_MSG_TUNNEL_CLOSE 23u
#define SLIVER_MSG_SHELL_RESIZE_REQ 135u
#define SLIVER_MSG_CURRENT_TOKEN_OWNER_REQ 100u
#define SLIVER_MSG_SCREENSHOT_REQ 47u
#define SLIVER_MSG_SCREENSHOT 48u
#define SLIVER_MSG_NETSTAT_REQ 49u
#define SLIVER_MSG_NETSTAT 49u
#define SLIVER_MSG_MOUNT_REQ 134u
#define SLIVER_MSG_MOUNT 134u
#define SLIVER_MSG_IFCONFIG_REQ 42u
#define SLIVER_MSG_IFCONFIG 43u
#define SLIVER_MSG_MV_REQ 98u
#define SLIVER_MSG_MV 99u
#define SLIVER_MSG_CP_REQ 127u
#define SLIVER_MSG_CP 128u
#define SLIVER_MSG_CHMOD_REQ 109u
#define SLIVER_MSG_CHMOD 110u
#define SLIVER_MSG_CHTIMES_REQ 113u
#define SLIVER_MSG_CHTIMES 114u
#define SLIVER_MSG_CURRENT_TOKEN_OWNER 101u
/* Response id of rev2self (MsgRevToSelf). The service side matches responses by
 * envelope id, so this is informational, but it keeps the table honest. */
#define SLIVER_MSG_REV_TO_SELF 30u
/* SocksData - one frame of a SOCKS connection relayed through a tunnel. 82 follows
 * MsgPortfwd/MsgPortfwdReq (80/81) in the official enum. */
#define SLIVER_MSG_SOCKS_DATA 82u

/* SocksData{Data=1, CloseConn=2, Username=3, Password=4, Sequence=5, Ack=6, Capabilities=7,
 * TunnelID=8, Request=9}. Only the fields the relay needs are decoded. */
typedef struct {
  const void *data;
  size_t data_len;
  int close_conn;
  uint64_t sequence;
  uint64_t ack;
  uint64_t tunnel_id;
  uint64_t capabilities;
  /* SocksData.Username/Password carry the destination: host and port. */
  char username[256];
  char password[32];
} sliver_socks_data_t;

/* SOCKS flow control V1 (sliverpb/capabilities.go): Register.Capabilities advertises
 * CapabilitySocksFlowControlV1 to the server, which intersects it with the client's request. */
#define SLIVER_REG_CAP_SOCKS_FLOW_CONTROL_V1 4ull
/* SocksFlowControlWindowV1 / SocksFlowControlAckBatchV1 (frames). */
#define SLIVER_SOCKS_FLOW_WINDOW_V1 64u
#define SLIVER_SOCKS_FLOW_ACK_BATCH_V1 16u

int sliver_socks_data_decode(const void *data, size_t len, sliver_socks_data_t *out);
/* Outbound frame: Data=1, CloseConn=2, Sequence=5, TunnelID=8. */
int sliver_socks_data_encode(sliver_buf_t *out, const void *data, size_t len, int close_conn,
                             uint64_t sequence, uint64_t tunnel_id);
/* Pure cumulative ACK control frame: SocksData{TunnelID=8, Ack=6} (V1 flow control). */
int sliver_socks_data_encode_ack(sliver_buf_t *out, uint64_t tunnel_id, uint64_t ack);

#define SLIVER_MSG_PORTFWD_REQ 80u
#define SLIVER_MSG_PORTFWD 81u
#define SLIVER_MSG_BEACON_REGISTER 93u
#define SLIVER_MSG_BEACON_TASKS 94u

/* --- beacon (MsgBeaconRegister / MsgBeaconTasks) ------------------------- */
/* BeaconRegister{ID=1, Interval=2, Jitter=3, Register=4, NextCheckin=5}. */
int sliver_beacon_register_encode(sliver_buf_t *out, const char *id, int64_t interval,
                                  int64_t jitter, const sliver_register_t *reg,
                                  int64_t next_checkin);
/* BeaconTasks{ID=1, Tasks=2 repeated Envelope, NextCheckin=3}. `tasks` is an
 * array of pre-encoded envelope buffers. */
int sliver_beacon_tasks_encode(sliver_buf_t *out, const char *id, int64_t next_checkin,
                               const sliver_buf_t *tasks, size_t task_count);
/* Decodes BeaconTasks into id/next_checkin plus an envelope array. Envelope data
 * borrows from `data`, so keep it alive while the tasks are in use. */
int sliver_beacon_tasks_decode(const void *data, size_t len, char *id, size_t id_cap,
                               int64_t *next_checkin, sliver_envelope_t *tasks,
                               size_t task_cap, size_t *task_count);
/* Request/response pairs used by the Windows/privilege/service/registry handlers.
 * Several services answer on the request type id (no distinct response constant in
 * constants.go), so those macros repeat the value intentionally. */
#define SLIVER_MSG_REV_TO_SELF_REQ 31u
/* v0.22 capability work (docs/refactor/48-plan-capabilities.md):
 * numbers come from protobuf/sliverpb/constants.go (iota order), verified against the
 * neighbouring values already defined here (MAKE_TOKEN_REQ 64, SERVICES_REQ 130). */
#define SLIVER_MSG_IMPERSONATE_REQ 26u
#define SLIVER_MSG_IMPERSONATE 27u
#define SLIVER_MSG_START_SERVICE_REQ 60u
#define SLIVER_MSG_START_SERVICE 61u

/* v0.22 W2: RunAs (28/29) and the msf-style TaskReq (2 -> 2, same number answer). */
#define SLIVER_MSG_RUNAS_REQ 28u
#define SLIVER_MSG_RUNAS 29u
#define SLIVER_MSG_TASK_REQ 2u

/* v0.22 W3: out-of-process execute-assembly (34 -> 36) and sideload (38 -> 39). */
#define SLIVER_MSG_INVOKE_EXECUTE_ASSEMBLY_REQ 34u
#define SLIVER_MSG_EXECUTE_ASSEMBLY 36u
/* Request to load and execute a .NET assembly in-process (Go constants.go: 102). */
#define SLIVER_MSG_INVOKE_IN_PROC_EXECUTE_ASSEMBLY_REQ 102u
#define SLIVER_MSG_SIDELOAD_REQ 38u
#define SLIVER_MSG_SIDELOAD 39u

/* v0.22 W4: migrate (37 -> 37, the reference answers with the same number). */
#define SLIVER_MSG_INVOKE_MIGRATE_REQ 37u

/* v0.22 W5: extensions (90/91/92, answers reuse the request number). */
#define SLIVER_MSG_REGISTER_EXTENSION_REQ 90u
#define SLIVER_MSG_CALL_EXTENSION_REQ 91u
#define SLIVER_MSG_LIST_EXTENSIONS_REQ 92u

/* v0.29: `wasm` console command RPC family (120..126). */
#define SLIVER_MSG_REGISTER_WASM_EXTENSION_REQ 120u
#define SLIVER_MSG_DEREGISTER_WASM_EXTENSION_REQ 121u
#define SLIVER_MSG_REGISTER_WASM_EXTENSION 122u
#define SLIVER_MSG_LIST_WASM_EXTENSIONS_REQ 123u
#define SLIVER_MSG_LIST_WASM_EXTENSIONS 124u
#define SLIVER_MSG_EXEC_WASM_EXTENSION_REQ 125u
#define SLIVER_MSG_EXEC_WASM_EXTENSION 126u

/* v0.22 W6: SSH command (86, answer reuses the request number). */
#define SLIVER_MSG_SSH_COMMAND_REQ 86u
#define SLIVER_MSG_INVOKE_GETSYSTEM_REQ 32u
#define SLIVER_MSG_GETSYSTEM 33u
#define SLIVER_MSG_SPAWN_DLL_REQ 40u
#define SLIVER_MSG_SPAWN_DLL 41u
#define SLIVER_MSG_MAKE_TOKEN_REQ 64u
#define SLIVER_MSG_MAKE_TOKEN 65u
#define SLIVER_MSG_REGISTRY_READ_REQ 71u
#define SLIVER_MSG_REGISTRY_WRITE_REQ 72u
#define SLIVER_MSG_REGISTRY_CREATE_KEY_REQ 73u
#define SLIVER_MSG_GETPRIVS_REQ 87u
#define SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ 88u
#define SLIVER_MSG_REGISTRY_LIST_VALUES_REQ 89u
#define SLIVER_MSG_REGISTRY_DELETE_KEY_REQ 97u
#define SLIVER_MSG_GREP_REQ 129u
#define SLIVER_MSG_STOP_SERVICE_REQ 62u
#define SLIVER_MSG_STOP_SERVICE 62u
#define SLIVER_MSG_REMOVE_SERVICE_REQ 63u
#define SLIVER_MSG_REMOVE_SERVICE 63u
#define SLIVER_MSG_SET_ENV_REQ 68u
#define SLIVER_MSG_SET_ENV 69u
#define SLIVER_MSG_UNSET_ENV_REQ 85u
#define SLIVER_MSG_UNSET_ENV 85u
#define SLIVER_MSG_PROCESS_DUMP_REQ 24u
#define SLIVER_MSG_PROCESS_DUMP 25u
#define SLIVER_MSG_RECONFIGURE_REQ 83u
#define SLIVER_MSG_RECONFIGURE 84u
#define SLIVER_MSG_KILL_SESSION_REQ 4u
#define SLIVER_MSG_EXECUTE_WINDOWS_REQ 70u
#define SLIVER_MSG_EXECUTE_WINDOWS 70u
#define SLIVER_MSG_CHOWN_REQ 111u
#define SLIVER_MSG_CHOWN 112u
#define SLIVER_MSG_MEMFILES_LIST_REQ 115u
#define SLIVER_MSG_MEMFILES_ADD_REQ 116u
#define SLIVER_MSG_MEMFILES_ADD 117u
#define SLIVER_MSG_MEMFILES_RM_REQ 118u
#define SLIVER_MSG_MEMFILES_RM 119u
#define SLIVER_MSG_SERVICES_REQ 130u
#define SLIVER_MSG_SERVICE_DETAIL_REQ 131u
#define SLIVER_MSG_START_SERVICE_BY_NAME_REQ 132u
#define SLIVER_MSG_REGISTRY_READ_HIVE_REQ 133u
#define SLIVER_MSG_EXECUTE_CHILDREN_REQ 136u

/* --- WireGuard port forwarders (wg-portfwd, messages 74-79) --------------- */
#define SLIVER_MSG_WG_START_PORTFWD_REQ 74u
#define SLIVER_MSG_WG_STOP_PORTFWD_REQ 75u
#define SLIVER_MSG_WG_START_SOCKS_REQ 76u
#define SLIVER_MSG_WG_STOP_SOCKS_REQ 77u
#define SLIVER_MSG_WG_LIST_FORWARDERS_REQ 78u
#define SLIVER_MSG_WG_LIST_SOCKS_REQ 79u

/* WGPortForwardStartReq{LocalPort=1, RemoteAddress=2, Request=9} */
typedef struct {
  int32_t local_port;
  char remote[128];
} sliver_wg_portfwd_start_req_t;

typedef struct {
  int32_t id;
  const char *local;
  const char *remote;
} sliver_wg_fwd_info_t;

int sliver_wg_portfwd_start_req_decode(const void *data, size_t len,
                                       sliver_wg_portfwd_start_req_t *out);
int sliver_wg_portfwd_stop_req_decode(const void *data, size_t len, int32_t *id);
/* WGPortForward{Forwarder=1, Response=9}; local==NULL|"" omits the Forwarder (error reply). */
int sliver_wg_portfwd_encode(sliver_buf_t *out, int32_t id, const char *local,
                             const char *remote, const char *err);
/* WGTCPForwarders{Forwarders=1 repeated, Response=9}. */
int sliver_wg_forwarders_encode(sliver_buf_t *out, const sliver_wg_fwd_info_t *fwds,
                                size_t count, const char *err);

/* WGSocksStartReq{Port=1, Request=9} / WGSocksStopReq{ID=1, Request=9}. */
int sliver_wg_socks_start_req_decode(const void *data, size_t len, int32_t *port);
int sliver_wg_socks_stop_req_decode(const void *data, size_t len, int32_t *id);
typedef struct {
  int32_t id;
  const char *local;
} sliver_wg_socks_info_t;
/* WGSocks{Server=1, Response=9}; local==NULL|"" omits the Server (error reply). */
int sliver_wg_socks_encode(sliver_buf_t *out, int32_t id, const char *local, const char *err);
/* WGSocksServers{Servers=1 repeated, Response=9}. */
int sliver_wg_socks_servers_encode(sliver_buf_t *out, const sliver_wg_socks_info_t *servers,
                                   size_t count, const char *err);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_PROTO_H */

















/* --- SetEnv / UnsetEnv (P2) --------------------------------------------- */
/* SetEnvReq{Variable=1(EnvVar{Key=1,Value=2}), Request=9}. */
int sliver_setenv_req_decode(const void *data, size_t len, char *key, size_t key_cap,
                             char *value, size_t value_cap);
/* UnsetEnvReq{Name=1, Request=9}. */
int sliver_unsetenv_req_decode(const void *data, size_t len, char *name, size_t cap);
/* ExecuteWindowsReq{Path=1, Args=2(repeated), Output=3, PPid=10}: the `execute -o`
 * path (parent-process spoofing). */
#define SLIVER_EXECW_MAX_ARGS 32
#define SLIVER_EXECW_ARG_MAX 512
int sliver_execute_windows_req_decode(const void *data, size_t len, char *path, size_t path_cap,
                                      char (*args)[SLIVER_EXECW_ARG_MAX], size_t max_args,
                                      size_t *argc_out, int *capture_out, uint32_t *ppid_out);
/* ChownReq{Path=1, Uid=2, Gid=3, Recursive=4}. */
int sliver_chown_req_decode(const void *data, size_t len, char *path, size_t path_cap, char *uid,
                            size_t uid_cap, char *gid, size_t gid_cap, int *recursive_out);
/* Chown{Path=1, Response=9}. */
int sliver_chown_encode(sliver_buf_t *out, const char *path, const char *err);


/* ProcessDumpReq{Pid=1, Timeout=2}. */
int sliver_procdump_req_decode(const void *data, size_t len, int32_t *pid, int32_t *timeout);
/* ProcessDump{Data=1, Response=9}. */
int sliver_process_dump_encode(sliver_buf_t *out, const void *data, size_t len, const char *err);
/* ReconfigureReq{ReconnectInterval=1, BeaconInterval=2, BeaconJitter=3, C2URI=4}; any
 * field left at 0 / empty means "leave it alone". */
int sliver_reconfigure_req_decode(const void *data, size_t len, int64_t *reconnect_ns,
                                 int64_t *beacon_interval_ns, int64_t *beacon_jitter_ns,
                                 char *c2_uri, size_t c2_uri_cap);
/* StopServiceReq / RemoveServiceReq{ServiceInfo=1(ServiceInfoReq{ServiceName=1,Hostname=2})}. */
int sliver_service_info_req_decode(const void *data, size_t len, char *name, size_t name_cap,
                                   char *hostname, size_t host_cap);
/* --- registry / service helpers (Windows; declared here so -Wmissing-prototypes is
 * satisfied and the compiler checks callers against the real signature) ------------- */
int sliver_reg_read_encode(sliver_buf_t *out, const char *value, const uint8_t *binary,
                           size_t binary_len, uint32_t type, const char *err);
int sliver_reg_names_encode(sliver_buf_t *out, char (*names)[256], int count, const char *err);
int sliver_service_name_decode(const void *data, size_t len, char *name, size_t cap);
int sliver_reg_hive_req_decode(const void *data, size_t len, char *root, size_t root_cap,
                               char *requested, size_t req_cap);
int sliver_reg_hive_encode(sliver_buf_t *out, const uint8_t *data, size_t len,
                           const char *encoder, const char *err);
