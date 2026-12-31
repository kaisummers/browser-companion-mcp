/*
 * AG-CR-185: Windows zero-port named-pipe helper for Browser Companion MCP.
 *
 * Narrow Win32 broker spawned by the detached Node pipe-holder (src/pipe-holder.ts):
 *   1. Secures the per-instance holder directory and atomically writes cdp.token with an
 *      owner-only + SYSTEM protected DACL (rejecting reparse points).
 *   2. Creates the single-instance named pipe with FILE_FLAG_FIRST_PIPE_INSTANCE,
 *      PIPE_REJECT_REMOTE_CLIENTS, and an explicit protected DACL allowing only the
 *      current user SID and SYSTEM while denying NETWORK and ANONYMOUS.
 *   3. Reads back the pipe DACL with GetSecurityInfo and fails closed on any mismatch.
 *   4. Creates a holder-owned kill-on-close Job Object and launches Chromium with
 *      --remote-debugging-pipe --remote-debugging-io-pipes=<read>,<write>, restricting
 *      inherited handles via PROC_THREAD_ATTRIBUTE_HANDLE_LIST to those two pipes only.
 *   5. Forwards raw bytes between the Node holder (over private stdin/stdout anonymous
 *      pipes) and both Chromium and the single local named-pipe client. Does not parse
 *      CDP or perform token authentication (auth stays in the Node holder).
 */

#define _WIN32_WINNT 0x0601
#define UNICODE
#define _UNICODE

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Binary frame types between Node pipe-holder and this helper over stdin/stdout. */
#define FRAME_SPEC_PIPE_NAME   0x01
#define FRAME_SPEC_HOLDER_DIR  0x02
#define FRAME_SPEC_TOKEN_PATH  0x03
#define FRAME_SPEC_TOKEN_DATA  0x04
#define FRAME_SPEC_BROWSER_BIN 0x05
#define FRAME_SPEC_BROWSER_ARG 0x06
#define FRAME_SPEC_GO          0x07

#define FRAME_READY            0x10
#define FRAME_ERROR            0x11
#define FRAME_BROWSER_DATA     0x20
#define FRAME_BROWSER_EXIT     0x21
#define FRAME_CLIENT_OPEN      0x30
#define FRAME_CLIENT_DATA      0x31
#define FRAME_CLIENT_CLOSE     0x32
#define FRAME_SHUTDOWN         0x40

#define MAX_FRAME_LEN          (4u * 1024u * 1024u)
#define MAX_SPEC_ARGS          256
#define IO_CHUNK_BYTES         32768

typedef struct {
    wchar_t *pipe_name;
    wchar_t *holder_dir;
    wchar_t *token_path;
    uint8_t *token_data;
    uint32_t token_len;
    wchar_t *browser_bin;
    wchar_t *browser_args[MAX_SPEC_ARGS];
    int browser_arg_count;
} launch_spec_t;

static CRITICAL_SECTION g_stdout_lock;
static CRITICAL_SECTION g_client_lock;
static HANDLE g_shutdown_event = NULL;
static HANDLE g_pipe = INVALID_HANDLE_VALUE;
static HANDLE g_browser_write = INVALID_HANDLE_VALUE;
static HANDLE g_browser_read = INVALID_HANDLE_VALUE;
static HANDLE g_browser_proc = NULL;
static HANDLE g_job = NULL;
static volatile LONG g_client_connected = 0;
static volatile LONG g_client_seq = 0;
static volatile LONG g_current_client_id = 0;

static void put_u32_be(uint8_t *out, uint32_t v) {
    out[0] = (uint8_t)((v >> 24) & 0xFFu);
    out[1] = (uint8_t)((v >> 16) & 0xFFu);
    out[2] = (uint8_t)((v >> 8) & 0xFFu);
    out[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t get_u32_be(const uint8_t *in) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static int read_exact(HANDLE h, uint8_t *buf, uint32_t len) {
    uint32_t got = 0;
    while (got < len) {
        DWORD n = 0;
        if (!ReadFile(h, buf + got, len - got, &n, NULL) || n == 0) {
            return 0;
        }
        got += (uint32_t)n;
    }
    return 1;
}

static int write_exact(HANDLE h, const uint8_t *buf, uint32_t len) {
    uint32_t sent = 0;
    while (sent < len) {
        DWORD n = 0;
        if (!WriteFile(h, buf + sent, len - sent, &n, NULL) || n == 0) {
            return 0;
        }
        sent += (uint32_t)n;
    }
    return 1;
}

static int send_frame(uint8_t type, const uint8_t *payload, uint32_t len) {
    uint8_t hdr[5];
    int ok = 1;
    hdr[0] = type;
    hdr[1] = (uint8_t)((len >> 24) & 0xFFu);
    hdr[2] = (uint8_t)((len >> 16) & 0xFFu);
    hdr[3] = (uint8_t)((len >> 8) & 0xFFu);
    hdr[4] = (uint8_t)(len & 0xFFu);

    EnterCriticalSection(&g_stdout_lock);
    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!write_exact(h_out, hdr, 5)) {
        ok = 0;
    } else if (len > 0 && payload != NULL) {
        if (!write_exact(h_out, payload, len)) {
            ok = 0;
        }
    }
    LeaveCriticalSection(&g_stdout_lock);
    return ok;
}

static int g_fail_exit_code = 1;

static void send_error_msg(const char *msg) {
    if (!msg) msg = "Windows pipe helper failed";
    send_frame(FRAME_ERROR, (const uint8_t *)msg, (uint32_t)strlen(msg));
}

/* One stderr line per failure. No secrets, and no path beyond the holder folder name. */
static void helper_stderr_fail(const char *stage, const char *reason, DWORD err, int exit_code) {
    fprintf(stderr, "bcm_win_pipe_helper: %s: %s (win32 error %lu)\n",
            stage ? stage : "unknown",
            reason ? reason : "failed",
            (unsigned long)err);
    fflush(stderr);
    g_fail_exit_code = exit_code;
}

static wchar_t *utf8_to_wide(const uint8_t *src, uint32_t len) {
    if (len == 0) {
        wchar_t *empty = (wchar_t *)calloc(1, sizeof(wchar_t));
        return empty;
    }
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)src, (int)len, NULL, 0);
    if (needed <= 0) return NULL;
    wchar_t *out = (wchar_t *)calloc((size_t)needed + 1, sizeof(wchar_t));
    if (!out) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)src, (int)len, out, needed) != needed) {
        free(out);
        return NULL;
    }
    out[needed] = L'\0';
    return out;
}

static int validate_pipe_name(const wchar_t *name) {
    const wchar_t *prefix = L"\\\\.\\pipe\\bcm-";
    size_t plen = wcslen(prefix);
    size_t nlen;
    if (!name) return 0;
    nlen = wcslen(name);
    if (nlen <= plen || nlen > 256) return 0;
    if (wcsncmp(name, prefix, plen) != 0) return 0;
    for (size_t i = plen; i < nlen; i++) {
        wchar_t c = name[i];
        int ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                 (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'-';
        if (!ok) return 0;
    }
    return 1;
}

static int get_current_user_sid(PSID *out_sid, wchar_t **out_sid_str) {
    HANDLE h_tok = NULL;
    DWORD needed = 0;
    PTOKEN_USER tu = NULL;
    DWORD sid_len = 0;
    PSID sid_copy = NULL;
    LPWSTR sid_str = NULL;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h_tok)) return 0;
    GetTokenInformation(h_tok, TokenUser, NULL, 0, &needed);
    if (needed == 0) {
        CloseHandle(h_tok);
        return 0;
    }
    tu = (PTOKEN_USER)malloc(needed);
    if (!tu || !GetTokenInformation(h_tok, TokenUser, tu, needed, &needed)) {
        free(tu);
        CloseHandle(h_tok);
        return 0;
    }
    CloseHandle(h_tok);

    sid_len = GetLengthSid(tu->User.Sid);
    sid_copy = (PSID)malloc(sid_len);
    if (!sid_copy || !CopySid(sid_len, sid_copy, tu->User.Sid)) {
        free(sid_copy);
        free(tu);
        return 0;
    }
    if (!ConvertSidToStringSidW(sid_copy, &sid_str)) {
        free(sid_copy);
        free(tu);
        return 0;
    }
    free(tu);
    *out_sid = sid_copy;
    *out_sid_str = sid_str;
    return 1;
}

static int build_owner_only_sd(const wchar_t *user_sid_str, PSECURITY_DESCRIPTOR *out_sd) {
    wchar_t sddl[512];
    int n = _snwprintf(
        sddl,
        sizeof(sddl) / sizeof(sddl[0]),
        L"O:%lsD:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;%ls)(A;;GA;;;SY)",
        user_sid_str,
        user_sid_str
    );
    if (n <= 0 || n >= (int)(sizeof(sddl) / sizeof(sddl[0]))) return 0;
    return ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, out_sd, NULL
    ) ? 1 : 0;
}

static int create_well_known_sid_buf(WELL_KNOWN_SID_TYPE kind, uint8_t *buf, DWORD *len) {
    *len = SECURITY_MAX_SID_SIZE;
    return CreateWellKnownSid(kind, NULL, (PSID)buf, len) ? 1 : 0;
}

static int is_full_access_mask(ACCESS_MASK m) {
    return m == GENERIC_ALL || m == FILE_ALL_ACCESS || (m & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
}

static int verify_pipe_dacl_exact(HANDLE h_pipe, PSID user_sid) {
    PSECURITY_DESCRIPTOR actual_sd = NULL;
    PACL actual_dacl = NULL;
    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD rev = 0;
    ACL_SIZE_INFORMATION info;
    uint8_t sys_sid[SECURITY_MAX_SID_SIZE];
    uint8_t net_sid[SECURITY_MAX_SID_SIZE];
    uint8_t anon_sid[SECURITY_MAX_SID_SIZE];
    DWORD sys_len = 0, net_len = 0, anon_len = 0;
    int seen_user = 0, seen_sys = 0, seen_net = 0, seen_anon = 0;

    if (!create_well_known_sid_buf(WinLocalSystemSid, sys_sid, &sys_len)) return 0;
    if (!create_well_known_sid_buf(WinNetworkSid, net_sid, &net_len)) return 0;
    if (!create_well_known_sid_buf(WinAnonymousSid, anon_sid, &anon_len)) return 0;

    if (GetSecurityInfo(
            h_pipe, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, &actual_dacl, NULL, &actual_sd) != ERROR_SUCCESS) {
        return 0;
    }
    if (!actual_sd || !actual_dacl) {
        if (actual_sd) LocalFree(actual_sd);
        return 0;
    }
    if (!GetSecurityDescriptorControl(actual_sd, &ctrl, &rev) ||
        (ctrl & SE_DACL_PROTECTED) == 0) {
        LocalFree(actual_sd);
        return 0;
    }
    if (!GetAclInformation(actual_dacl, &info, sizeof(info), AclSizeInformation) ||
        info.AceCount != 4) {
        LocalFree(actual_sd);
        return 0;
    }

    for (DWORD i = 0; i < info.AceCount; i++) {
        LPVOID ace = NULL;
        ACE_HEADER *hdr = NULL;
        if (!GetAce(actual_dacl, i, &ace) || !ace) {
            LocalFree(actual_sd);
            return 0;
        }
        hdr = (ACE_HEADER *)ace;
        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            ACCESS_ALLOWED_ACE *a = (ACCESS_ALLOWED_ACE *)ace;
            PSID sid = (PSID)&a->SidStart;
            if (!is_full_access_mask(a->Mask)) {
                LocalFree(actual_sd);
                return 0;
            }
            if (EqualSid(sid, user_sid)) {
                seen_user++;
            } else if (EqualSid(sid, (PSID)sys_sid)) {
                seen_sys++;
            } else {
                LocalFree(actual_sd);
                return 0;
            }
        } else if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) {
            ACCESS_DENIED_ACE *d = (ACCESS_DENIED_ACE *)ace;
            PSID sid = (PSID)&d->SidStart;
            if (!is_full_access_mask(d->Mask)) {
                LocalFree(actual_sd);
                return 0;
            }
            if (EqualSid(sid, (PSID)net_sid)) {
                seen_net++;
            } else if (EqualSid(sid, (PSID)anon_sid)) {
                seen_anon++;
            } else {
                LocalFree(actual_sd);
                return 0;
            }
        } else {
            LocalFree(actual_sd);
            return 0;
        }
    }

    LocalFree(actual_sd);
    return (seen_user == 1 && seen_sys == 1 && seen_net == 1 && seen_anon == 1) ? 1 : 0;
}

/* True when dir_path is ...\browser-companion-mcp or a folder below it (case-insensitive). */
static int is_managed_holder_dir(const wchar_t *dir_path) {
    const wchar_t *name = L"browser-companion-mcp";
    size_t nlen = wcslen(name);
    size_t len = wcslen(dir_path);
    for (size_t i = 0; i + nlen <= len; i++) {
        int at_start = (i == 0) || dir_path[i - 1] == L'\\' || dir_path[i - 1] == L'/';
        if (!at_start) continue;
        if (_wcsnicmp(dir_path + i, name, nlen) != 0) continue;
        wchar_t after = dir_path[i + nlen];
        if (after == L'\0' || after == L'\\' || after == L'/') return 1;
    }
    return 0;
}

static PSID g_token_owner_sid = NULL;
static int g_token_owner_enabled_group = 0;
static DWORD holder_dir_fail_win32 = 0;
static const char *holder_dir_fail_reason = "reparse point or ACL failure";

static void note_dir_fail(const char *reason, DWORD err) {
    holder_dir_fail_reason = reason;
    holder_dir_fail_win32 = err;
}

/* Load the process token's default owner (TokenOwner) and whether that SID is an enabled group. */
static int load_token_default_owner(void) {
    HANDLE h_tok = NULL;
    DWORD needed = 0;
    PTOKEN_OWNER to = NULL;
    DWORD sid_len = 0;
    BOOL member = FALSE;
    if (g_token_owner_sid) return 1;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h_tok)) return 0;
    GetTokenInformation(h_tok, TokenOwner, NULL, 0, &needed);
    if (needed == 0) {
        CloseHandle(h_tok);
        return 0;
    }
    to = (PTOKEN_OWNER)malloc(needed);
    if (!to || !GetTokenInformation(h_tok, TokenOwner, to, needed, &needed)) {
        free(to);
        CloseHandle(h_tok);
        return 0;
    }
    CloseHandle(h_tok);
    sid_len = GetLengthSid(to->Owner);
    g_token_owner_sid = (PSID)malloc(sid_len);
    if (!g_token_owner_sid || !CopySid(sid_len, g_token_owner_sid, to->Owner)) {
        free(g_token_owner_sid);
        g_token_owner_sid = NULL;
        free(to);
        return 0;
    }
    free(to);
    if (CheckTokenMembership(NULL, g_token_owner_sid, &member) && member) {
        g_token_owner_enabled_group = 1;
    }
    return 1;
}

/*
 * Owner acceptance for an existing holder folder or cdp.token:
 *   1 = owner is the current user SID
 *   2 = owner is TokenOwner and that SID is an enabled group of this token
 *   0 = any other owner
 */
static int classify_holder_owner(PSID owner, PSID user_sid) {
    if (!owner || !user_sid) return 0;
    if (EqualSid(owner, user_sid)) return 1;
    if (g_token_owner_sid && EqualSid(owner, g_token_owner_sid) && g_token_owner_enabled_group) return 2;
    return 0;
}

static int read_object_owner(const wchar_t *path, PSID *out_owner, PSECURITY_DESCRIPTOR *out_sd) {
    *out_owner = NULL;
    *out_sd = NULL;
    if (GetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                              out_owner, NULL, NULL, NULL, out_sd) != ERROR_SUCCESS) {
        return 0;
    }
    return 1;
}

static int apply_user_owner_and_protected_dacl(const wchar_t *path, SECURITY_ATTRIBUTES *sa, PSID user_sid, int set_owner) {
    PACL dacl = NULL;
    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    SECURITY_INFORMATION sec_info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if (set_owner) sec_info |= OWNER_SECURITY_INFORMATION;
    if (!GetSecurityDescriptorDacl(sa->lpSecurityDescriptor, &dacl_present, &dacl, &dacl_defaulted) ||
        !dacl_present || !dacl) {
        note_dir_fail("failed to read protected owner-only DACL", GetLastError());
        return 0;
    }
    DWORD status = SetNamedSecurityInfoW(
            (LPWSTR)path,
            SE_FILE_OBJECT,
            sec_info,
            set_owner ? user_sid : NULL, NULL, dacl, NULL);
    if (status != ERROR_SUCCESS) {
        note_dir_fail(
            set_owner
                ? "failed to set current-user owner and protected DACL"
                : "failed to apply protected owner-only DACL",
            status
        );
        return 0;
    }
    return 1;
}

/*
 * AG-CR-185: create (if missing) and secure one holder directory.
 * New directories are created with the current user as owner and a protected DACL.
 * An existing directory is accepted when owned by the current user, or when owned by
 * this token's default owner if that SID is an enabled group; the owner is then reset
 * to the current user. Any other owner fails closed. Reparse points are refused.
 */
static int secure_one_holder_dir(const wchar_t *dir_path, SECURITY_ATTRIBUTES *sa, PSID user_sid, int create_if_missing) {
    DWORD attrs = GetFileAttributesW(dir_path);
    int created = 0;
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (!create_if_missing) {
            note_dir_fail("directory is missing", GetLastError());
            return 0;
        }
        if (!CreateDirectoryW(dir_path, sa)) {
            DWORD err = GetLastError();
            if (err != ERROR_ALREADY_EXISTS) {
                note_dir_fail("could not create directory", err);
                return 0;
            }
        } else {
            created = 1;
        }
        attrs = GetFileAttributesW(dir_path);
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            note_dir_fail("directory is missing after create", GetLastError());
            return 0;
        }
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        note_dir_fail("directory is a reparse point", ERROR_CANT_ACCESS_FILE);
        return 0;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        note_dir_fail("path exists but is not a directory", ERROR_DIRECTORY);
        return 0;
    }
    int need_set_owner = 0;
    {
        PSID owner = NULL;
        PSECURITY_DESCRIPTOR osd = NULL;
        int kind;
        if (!read_object_owner(dir_path, &owner, &osd)) {
            note_dir_fail("could not read directory owner", GetLastError());
            return 0;
        }
        kind = classify_holder_owner(owner, user_sid);
        if (osd) LocalFree(osd);
        if (!created && kind == 0) {
            note_dir_fail("directory owner is neither the current user nor this token's enabled default owner; delete browser-companion-mcp with rmdir /s /q \"%LOCALAPPDATA%\\browser-companion-mcp\" and run again", ERROR_ACCESS_DENIED);
            return 0;
        }
        if (kind != 1) need_set_owner = 1;
    }
    return apply_user_owner_and_protected_dacl(dir_path, sa, user_sid, need_set_owner);
}

static int ensure_dir_recursive_owner_only(const wchar_t *dir_path, SECURITY_ATTRIBUTES *sa, PSID user_sid) {
    if (!dir_path || !dir_path[0]) return 0;

    /* Secure the parent chain first: missing parents are created; existing parents are secured only
     * when they are the browser-companion-mcp base folder or below it (never %LOCALAPPDATA% itself). */
    size_t len = wcslen(dir_path);
    wchar_t *copy = (wchar_t *)malloc((len + 1) * sizeof(wchar_t));
    if (!copy) return 0;
    wcscpy(copy, dir_path);
    while (len > 3 && (copy[len - 1] == L'\\' || copy[len - 1] == L'/')) {
        copy[--len] = L'\0';
    }
    wchar_t *slash = wcsrchr(copy, L'\\');
    if (!slash) slash = wcsrchr(copy, L'/');
    if (slash && slash > copy + 2) {
        *slash = L'\0';
        if (GetFileAttributesW(copy) == INVALID_FILE_ATTRIBUTES) {
            /* Missing ancestors outside browser-companion-mcp are created but not re-ACL'd. */
            if (is_managed_holder_dir(copy)) {
                if (!ensure_dir_recursive_owner_only(copy, sa, user_sid)) {
                    free(copy);
                    return 0;
                }
            } else {
                if (!CreateDirectoryW(copy, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
                    note_dir_fail("could not create parent directory", GetLastError());
                    free(copy);
                    return 0;
                }
                DWORD pattrs = GetFileAttributesW(copy);
                if (pattrs == INVALID_FILE_ATTRIBUTES ||
                    (pattrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                    (pattrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    note_dir_fail("parent directory is a reparse point or not a directory", GetLastError());
                    free(copy);
                    return 0;
                }
            }
        } else if (is_managed_holder_dir(copy)) {
            if (!ensure_dir_recursive_owner_only(copy, sa, user_sid)) {
                free(copy);
                return 0;
            }
        } else {
            DWORD pattrs = GetFileAttributesW(copy);
            if ((pattrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                (pattrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                note_dir_fail("parent directory is a reparse point or not a directory", GetLastError());
                free(copy);
                return 0;
            }
        }
    }
    free(copy);

    return secure_one_holder_dir(dir_path, sa, user_sid, 1);
}

static int write_token_atomic_owner_only(
    const wchar_t *token_path,
    const uint8_t *token_data,
    uint32_t token_len,
    SECURITY_ATTRIBUTES *sa
) {
    DWORD attrs;
    wchar_t tmp_path[MAX_PATH + 64];
    HANDLE hf;

    if (!token_path || !token_data || token_len < 32) return 0;
    attrs = GetFileAttributesW(token_path);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        note_dir_fail("cdp.token is a reparse point", ERROR_CANT_ACCESS_FILE);
        return 0;
    }
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        PSID owner = NULL;
        PSECURITY_DESCRIPTOR osd = NULL;
        PSID user_sid = NULL;
        BOOL owner_defaulted = FALSE;
        int kind;
        if (!GetSecurityDescriptorOwner(sa->lpSecurityDescriptor, &user_sid, &owner_defaulted) || !user_sid) {
            note_dir_fail("could not read current user SID", GetLastError());
            return 0;
        }
        if (!read_object_owner(token_path, &owner, &osd)) {
            note_dir_fail("could not read cdp.token owner", GetLastError());
            return 0;
        }
        kind = classify_holder_owner(owner, user_sid);
        if (osd) LocalFree(osd);
        if (kind == 0) {
            note_dir_fail("cdp.token owner is neither the current user nor this token's enabled default owner; delete browser-companion-mcp with rmdir /s /q \"%LOCALAPPDATA%\\browser-companion-mcp\" and run again", ERROR_ACCESS_DENIED);
            return 0;
        }
    }

    int n = _snwprintf(
        tmp_path,
        sizeof(tmp_path) / sizeof(tmp_path[0]),
        L"%ls.tmp.%lu",
        token_path,
        (unsigned long)GetCurrentProcessId()
    );
    if (n <= 0 || n >= (int)(sizeof(tmp_path) / sizeof(tmp_path[0]))) return 0;

    hf = CreateFileW(
        tmp_path,
        GENERIC_WRITE,
        0,
        sa,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hf == INVALID_HANDLE_VALUE) return 0;
    if (!write_exact(hf, token_data, token_len) || !FlushFileBuffers(hf)) {
        CloseHandle(hf);
        DeleteFileW(tmp_path);
        return 0;
    }
    CloseHandle(hf);

    if (!MoveFileExW(tmp_path, token_path, MOVEFILE_REPLACE_EXISTING)) {
        note_dir_fail("could not replace cdp.token", GetLastError());
        DeleteFileW(tmp_path);
        return 0;
    }
    {
        PSID user_sid = NULL;
        BOOL owner_defaulted = FALSE;
        if (!GetSecurityDescriptorOwner(sa->lpSecurityDescriptor, &user_sid, &owner_defaulted) || !user_sid) {
            note_dir_fail("could not read current user SID", GetLastError());
            return 0;
        }
        int need_set_owner = 0;
        PSID tok_owner = NULL;
        PSECURITY_DESCRIPTOR tok_osd = NULL;
        if (read_object_owner(token_path, &tok_owner, &tok_osd)) {
            if (!tok_owner || !EqualSid(tok_owner, user_sid)) need_set_owner = 1;
            if (tok_osd) LocalFree(tok_osd);
        }
        if (!apply_user_owner_and_protected_dacl(token_path, sa, user_sid, need_set_owner)) return 0;
    }
    return 1;
}

/* Windows CommandLineToArgvW-compatible argument quoting. */
static int append_quoted_arg(wchar_t **buf, size_t *cap, size_t *len, const wchar_t *arg) {
    int needs_quote = (arg[0] == L'\0');
    for (const wchar_t *p = arg; *p; p++) {
        if (*p == L' ' || *p == L'\t' || *p == L'"') {
            needs_quote = 1;
            break;
        }
    }
    size_t extra = wcslen(arg) * 2 + 8;
    if (*len + extra >= *cap) {
        size_t new_cap = (*cap + extra) * 2;
        wchar_t *nb = (wchar_t *)realloc(*buf, new_cap * sizeof(wchar_t));
        if (!nb) return 0;
        *buf = nb;
        *cap = new_cap;
    }
    if (*len > 0) {
        (*buf)[(*len)++] = L' ';
    }
    if (!needs_quote) {
        size_t alen = wcslen(arg);
        memcpy(*buf + *len, arg, alen * sizeof(wchar_t));
        *len += alen;
        (*buf)[*len] = L'\0';
        return 1;
    }
    (*buf)[(*len)++] = L'"';
    size_t bs = 0;
    for (const wchar_t *p = arg; *p; p++) {
        if (*p == L'\\') {
            bs++;
        } else if (*p == L'"') {
            for (size_t i = 0; i < bs * 2 + 1; i++) (*buf)[(*len)++] = L'\\';
            (*buf)[(*len)++] = L'"';
            bs = 0;
        } else {
            for (size_t i = 0; i < bs; i++) (*buf)[(*len)++] = L'\\';
            bs = 0;
            (*buf)[(*len)++] = *p;
        }
    }
    for (size_t i = 0; i < bs * 2; i++) (*buf)[(*len)++] = L'\\';
    (*buf)[(*len)++] = L'"';
    (*buf)[*len] = L'\0';
    return 1;
}

static int launch_browser_with_pipes(
    const launch_spec_t *spec,
    HANDLE *out_holder_write,
    HANDLE *out_holder_read,
    HANDLE *out_proc,
    DWORD *out_pid,
    uint64_t *out_start_ticks,
    HANDLE *out_job
) {
    SECURITY_ATTRIBUTES pipe_sa;
    HANDLE h_browser_read = INVALID_HANDLE_VALUE;
    HANDLE h_holder_write = INVALID_HANDLE_VALUE;
    HANDLE h_holder_read = INVALID_HANDLE_VALUE;
    HANDLE h_browser_write = INVALID_HANDLE_VALUE;
    HANDLE h_job = NULL;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    SIZE_T attr_size = 0;
    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
    STARTUPINFOEXW si;
    PROCESS_INFORMATION pi;
    HANDLE inherit_handles[2];
    wchar_t io_pipes_arg[128];
    wchar_t *cmdline = NULL;
    size_t cmd_cap = 1024, cmd_len = 0;

    /* Refuse any --remote-debugging-port arg: zero-port invariant. */
    for (int i = 0; i < spec->browser_arg_count; i++) {
        if (wcsncmp(spec->browser_args[i], L"--remote-debugging-port", 23) == 0) {
            return 0;
        }
    }

    ZeroMemory(&pipe_sa, sizeof(pipe_sa));
    pipe_sa.nLength = sizeof(pipe_sa);
    pipe_sa.bInheritHandle = FALSE;

    if (!CreatePipe(&h_browser_read, &h_holder_write, &pipe_sa, 65536)) goto fail;
    if (!CreatePipe(&h_holder_read, &h_browser_write, &pipe_sa, 65536)) goto fail;

    /* Mark ONLY the two browser pipe ends inheritable. */
    if (!SetHandleInformation(h_browser_read, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) goto fail;
    if (!SetHandleInformation(h_browser_write, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) goto fail;
    if (!SetHandleInformation(h_holder_write, HANDLE_FLAG_INHERIT, 0)) goto fail;
    if (!SetHandleInformation(h_holder_read, HANDLE_FLAG_INHERIT, 0)) goto fail;

    h_job = CreateJobObjectW(NULL, NULL);
    if (!h_job) goto fail;
    ZeroMemory(&jeli, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) goto fail;

    _snwprintf(
        io_pipes_arg,
        sizeof(io_pipes_arg) / sizeof(io_pipes_arg[0]),
        L"--remote-debugging-io-pipes=%llu,%llu",
        (unsigned long long)(uintptr_t)h_browser_read,
        (unsigned long long)(uintptr_t)h_browser_write
    );

    cmdline = (wchar_t *)calloc(cmd_cap, sizeof(wchar_t));
    if (!cmdline) goto fail;
    if (!append_quoted_arg(&cmdline, &cmd_cap, &cmd_len, spec->browser_bin)) goto fail;
    for (int i = 0; i < spec->browser_arg_count; i++) {
        if (wcscmp(spec->browser_args[i], L"--remote-debugging-pipe") == 0) continue;
        if (!append_quoted_arg(&cmdline, &cmd_cap, &cmd_len, spec->browser_args[i])) goto fail;
    }
    if (!append_quoted_arg(&cmdline, &cmd_cap, &cmd_len, L"--remote-debugging-pipe")) goto fail;
    if (!append_quoted_arg(&cmdline, &cmd_cap, &cmd_len, io_pipes_arg)) goto fail;

    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
    attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size);
    if (!attr_list || !InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) goto fail;

    inherit_handles[0] = h_browser_read;
    inherit_handles[1] = h_browser_write;
    if (!UpdateProcThreadAttribute(
            attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_handles, sizeof(inherit_handles), NULL, NULL)) {
        DeleteProcThreadAttributeList(attr_list);
        goto fail;
    }

    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = attr_list;

    if (!CreateProcessW(
            spec->browser_bin,
            cmdline,
            NULL,
            NULL,
            TRUE,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED,
            NULL,
            NULL,
            &si.StartupInfo,
            &pi)) {
        DeleteProcThreadAttributeList(attr_list);
        goto fail;
    }
    DeleteProcThreadAttributeList(attr_list);
    free(attr_list);
    attr_list = NULL;
    free(cmdline);
    cmdline = NULL;

    /* Close browser pipe ends in helper immediately after CreateProcessW. */
    CloseHandle(h_browser_read);
    CloseHandle(h_browser_write);
    h_browser_read = INVALID_HANDLE_VALUE;
    h_browser_write = INVALID_HANDLE_VALUE;

    if (!AssignProcessToJobObject(h_job, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        goto fail;
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    FILETIME ft_create, ft_exit, ft_kernel, ft_user;
    uint64_t ticks = 0;
    if (GetProcessTimes(pi.hProcess, &ft_create, &ft_exit, &ft_kernel, &ft_user)) {
        ticks = ((uint64_t)ft_create.dwHighDateTime << 32) | (uint64_t)ft_create.dwLowDateTime;
    }

    *out_holder_write = h_holder_write;
    *out_holder_read = h_holder_read;
    *out_proc = pi.hProcess;
    *out_pid = pi.dwProcessId;
    *out_start_ticks = ticks;
    *out_job = h_job;
    return 1;

fail:
    if (attr_list) free(attr_list);
    if (cmdline) free(cmdline);
    if (h_browser_read != INVALID_HANDLE_VALUE) CloseHandle(h_browser_read);
    if (h_browser_write != INVALID_HANDLE_VALUE) CloseHandle(h_browser_write);
    if (h_holder_write != INVALID_HANDLE_VALUE) CloseHandle(h_holder_write);
    if (h_holder_read != INVALID_HANDLE_VALUE) CloseHandle(h_holder_read);
    if (h_job) CloseHandle(h_job);
    return 0;
}

static DWORD WINAPI browser_reader_thread(LPVOID param) {
    (void)param;
    uint8_t buf[IO_CHUNK_BYTES];
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(g_browser_read, buf, sizeof(buf), &n, NULL) || n == 0) {
            break;
        }
        if (!send_frame(FRAME_BROWSER_DATA, buf, (uint32_t)n)) {
            break;
        }
    }
    DWORD exit_code = 0;
    if (g_browser_proc) {
        WaitForSingleObject(g_browser_proc, 5000);
        GetExitCodeProcess(g_browser_proc, &exit_code);
    }
    uint8_t code_buf[4];
    code_buf[0] = (uint8_t)((exit_code >> 24) & 0xFFu);
    code_buf[1] = (uint8_t)((exit_code >> 16) & 0xFFu);
    code_buf[2] = (uint8_t)((exit_code >> 8) & 0xFFu);
    code_buf[3] = (uint8_t)(exit_code & 0xFFu);
    send_frame(FRAME_BROWSER_EXIT, code_buf, 4);
    SetEvent(g_shutdown_event);
    return 0;
}

static int write_pipe_overlapped(const uint8_t *buf, uint32_t len) {
    OVERLAPPED ov;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) return 0;
    uint32_t sent = 0;
    int ok = 1;
    while (sent < len) {
        DWORD n = 0;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = ev;
        ResetEvent(ev);
        BOOL res = WriteFile(g_pipe, buf + sent, len - sent, &n, &ov);
        if (!res) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                ok = 0;
                break;
            }
            HANDLE waits[2] = { ev, g_shutdown_event };
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, 5000);
            if (w != WAIT_OBJECT_0 || !GetOverlappedResult(g_pipe, &ov, &n, FALSE)) {
                CancelIoEx(g_pipe, &ov);
                ok = 0;
                break;
            }
        }
        if (n == 0) {
            ok = 0;
            break;
        }
        sent += (uint32_t)n;
    }
    CloseHandle(ev);
    return ok;
}

static DWORD WINAPI pipe_server_thread(LPVOID param) {
    (void)param;
    HANDLE io_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    uint8_t buf[IO_CHUNK_BYTES];
    if (!io_ev) return 1;

    while (WaitForSingleObject(g_shutdown_event, 0) != WAIT_OBJECT_0) {
        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = io_ev;
        ResetEvent(io_ev);

        BOOL connected = ConnectNamedPipe(g_pipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            } else if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = { io_ev, g_shutdown_event };
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0) {
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(g_pipe, &ov, &dummy, FALSE);
                } else {
                    CancelIoEx(g_pipe, &ov);
                    break;
                }
            }
        }
        if (!connected) {
            DisconnectNamedPipe(g_pipe);
            continue;
        }

        EnterCriticalSection(&g_client_lock);
        InterlockedExchange(&g_client_connected, 1);
        {
            LONG cid = InterlockedIncrement(&g_client_seq);
            uint8_t idbuf[4];
            InterlockedExchange(&g_current_client_id, cid);
            LeaveCriticalSection(&g_client_lock);
            put_u32_be(idbuf, (uint32_t)cid);
            if (!send_frame(FRAME_CLIENT_OPEN, idbuf, 4)) {
                DisconnectNamedPipe(g_pipe);
                InterlockedExchange(&g_client_connected, 0);
                break;
            }
        }
        while (WaitForSingleObject(g_shutdown_event, 0) != WAIT_OBJECT_0 &&
               InterlockedCompareExchange(&g_client_connected, 1, 1) == 1) {
            DWORD n = 0;
            ZeroMemory(&ov, sizeof(ov));
            ov.hEvent = io_ev;
            ResetEvent(io_ev);
            BOOL r = ReadFile(g_pipe, buf, sizeof(buf), &n, &ov);
            if (!r) {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING) {
                    HANDLE waits[2] = { io_ev, g_shutdown_event };
                    DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                    if (w != WAIT_OBJECT_0 || !GetOverlappedResult(g_pipe, &ov, &n, FALSE)) {
                        CancelIoEx(g_pipe, &ov);
                        break;
                    }
                } else {
                    break;
                }
            }
            if (n == 0) break;
            if (!send_frame(FRAME_CLIENT_DATA, buf, (uint32_t)n)) {
                break;
            }
        }

        EnterCriticalSection(&g_client_lock);
        InterlockedExchange(&g_client_connected, 0);
        DisconnectNamedPipe(g_pipe);
        LeaveCriticalSection(&g_client_lock);
        {
            uint8_t idbuf[4];
            put_u32_be(idbuf, (uint32_t)InterlockedCompareExchange(&g_current_client_id, 0, 0));
            send_frame(FRAME_CLIENT_CLOSE, idbuf, 4);
        }
    }

    CloseHandle(io_ev);
    return 0;
}

static int read_launch_spec(HANDLE h_in, launch_spec_t *spec) {
    uint8_t hdr[5];
    ZeroMemory(spec, sizeof(*spec));
    for (;;) {
        if (!read_exact(h_in, hdr, 5)) return 0;
        uint8_t type = hdr[0];
        uint32_t len = ((uint32_t)hdr[1] << 24) | ((uint32_t)hdr[2] << 16) |
                       ((uint32_t)hdr[3] << 8) | (uint32_t)hdr[4];
        if (len > MAX_FRAME_LEN) return 0;

        uint8_t *payload = NULL;
        if (len > 0) {
            payload = (uint8_t *)malloc(len);
            if (!payload || !read_exact(h_in, payload, len)) {
                free(payload);
                return 0;
            }
        }

        if (type == FRAME_SPEC_GO) {
            free(payload);
            return (spec->pipe_name && spec->holder_dir && spec->token_path &&
                    spec->token_data && spec->browser_bin) ? 1 : 0;
        } else if (type == FRAME_SPEC_PIPE_NAME) {
            free(spec->pipe_name);
            spec->pipe_name = utf8_to_wide(payload, len);
        } else if (type == FRAME_SPEC_HOLDER_DIR) {
            free(spec->holder_dir);
            spec->holder_dir = utf8_to_wide(payload, len);
        } else if (type == FRAME_SPEC_TOKEN_PATH) {
            free(spec->token_path);
            spec->token_path = utf8_to_wide(payload, len);
        } else if (type == FRAME_SPEC_TOKEN_DATA) {
            free(spec->token_data);
            spec->token_data = payload;
            spec->token_len = len;
            payload = NULL;
        } else if (type == FRAME_SPEC_BROWSER_BIN) {
            free(spec->browser_bin);
            spec->browser_bin = utf8_to_wide(payload, len);
        } else if (type == FRAME_SPEC_BROWSER_ARG) {
            if (spec->browser_arg_count >= MAX_SPEC_ARGS) {
                free(payload);
                return 0;
            }
            wchar_t *w = utf8_to_wide(payload, len);
            if (!w) {
                free(payload);
                return 0;
            }
            spec->browser_args[spec->browser_arg_count++] = w;
        } else {
            free(payload);
            return 0;
        }
        free(payload);
    }
}

static void free_launch_spec(launch_spec_t *spec) {
    free(spec->pipe_name);
    free(spec->holder_dir);
    free(spec->token_path);
    if (spec->token_data) {
        SecureZeroMemory(spec->token_data, spec->token_len);
        free(spec->token_data);
    }
    free(spec->browser_bin);
    for (int i = 0; i < spec->browser_arg_count; i++) {
        free(spec->browser_args[i]);
    }
}


static int verify_token_file_acl(const wchar_t *token_path, PSID user_sid) {
    DWORD attrs = GetFileAttributesW(token_path);
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD rev = 0;
    ACL_SIZE_INFORMATION info;
    uint8_t sys_sid[SECURITY_MAX_SID_SIZE];
    DWORD sys_len = 0;
    int seen_user = 0, seen_sys = 0;
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return 0;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) return 0;
    if (!create_well_known_sid_buf(WinLocalSystemSid, sys_sid, &sys_len)) return 0;
    if (GetNamedSecurityInfoW((LPWSTR)token_path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, &dacl, NULL, &sd) != ERROR_SUCCESS) {
        return 0;
    }
    if (!sd || !dacl) {
        if (sd) LocalFree(sd);
        return 0;
    }
    if (!GetSecurityDescriptorControl(sd, &ctrl, &rev) || (ctrl & SE_DACL_PROTECTED) == 0) {
        LocalFree(sd);
        return 0;
    }
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) {
        LocalFree(sd);
        return 0;
    }
    for (DWORD i = 0; i < info.AceCount; i++) {
        LPVOID ace = NULL;
        ACE_HEADER *hdr = NULL;
        if (!GetAce(dacl, i, &ace) || !ace) {
            LocalFree(sd);
            return 0;
        }
        hdr = (ACE_HEADER *)ace;
        if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            LocalFree(sd);
            return 0;
        }
        {
            ACCESS_ALLOWED_ACE *a = (ACCESS_ALLOWED_ACE *)ace;
            PSID sid = (PSID)&a->SidStart;
            if ((hdr->AceFlags & INHERITED_ACE) != 0) {
                LocalFree(sd);
                return 0;
            }
            if (EqualSid(sid, user_sid)) seen_user++;
            else if (EqualSid(sid, (PSID)sys_sid)) seen_sys++;
            else {
                LocalFree(sd);
                return 0;
            }
        }
    }
    LocalFree(sd);
    return (seen_user >= 1 && seen_sys >= 1) ? 1 : 0;
}

int main(void) {
    {
        int wargc = 0;
        LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
        if (wargv && wargc >= 2 && wcscmp(wargv[1], L"--verify-token") == 0) {
            PSID user_sid = NULL;
            wchar_t *user_sid_str = NULL;
            int ok;
            if (wargc < 3 || !wargv[2] || !wargv[2][0]) {
                LocalFree(wargv);
                return 2;
            }
            if (!get_current_user_sid(&user_sid, &user_sid_str)) {
                LocalFree(wargv);
                return 2;
            }
            ok = verify_token_file_acl(wargv[2], user_sid);
            LocalFree(wargv);
            if (user_sid_str) LocalFree(user_sid_str);
            free(user_sid);
            return ok ? 0 : 1;
        }
        if (wargv) LocalFree(wargv);
    }
    HANDLE h_in;
    launch_spec_t spec;
    PSID user_sid = NULL;
    wchar_t *user_sid_str = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    DWORD browser_pid = 0;
    uint64_t browser_ticks = 0;
    HANDLE t_browser = NULL;
    HANDLE t_pipe = NULL;

    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    InitializeCriticalSection(&g_stdout_lock);
    InitializeCriticalSection(&g_client_lock);
    g_shutdown_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_shutdown_event) {
        helper_stderr_fail("init", "could not create shutdown event", GetLastError(), 10);
        return 10;
    }

    h_in = GetStdHandle(STD_INPUT_HANDLE);
    if (!read_launch_spec(h_in, &spec)) {
        send_error_msg("Invalid or incomplete launch spec");
        helper_stderr_fail("launch_spec", "invalid or incomplete launch spec", GetLastError(), 11);
        return 11;
    }

    if (!validate_pipe_name(spec.pipe_name)) {
        send_error_msg("Invalid Windows named pipe name");
        helper_stderr_fail("pipe_name", "invalid Windows named pipe name", ERROR_INVALID_NAME, 12);
        free_launch_spec(&spec);
        return 12;
    }

    if (!get_current_user_sid(&user_sid, &user_sid_str) || !build_owner_only_sd(user_sid_str, &sd) || !load_token_default_owner()) {
        send_error_msg("Failed to build owner-only Windows security descriptor");
        helper_stderr_fail("security_descriptor", "failed to build owner-only Windows security descriptor", GetLastError(), 13);
        free_launch_spec(&spec);
        return 13;
    }

    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    if (!ensure_dir_recursive_owner_only(spec.holder_dir, &sa, user_sid)) {
        {
            char dir_err[256];
            _snprintf(dir_err, sizeof(dir_err), "Failed to secure Windows holder directory: %s", holder_dir_fail_reason);
            dir_err[sizeof(dir_err) - 1] = '\0';
            send_error_msg(dir_err);
        }
        helper_stderr_fail("holder_directory", holder_dir_fail_reason, holder_dir_fail_win32, 14);
        goto cleanup_fail;
    }

    /* Q1: claim the pipe name before writing cdp.token, so a colliding holder never replaces the live token. */
    g_pipe = CreateNamedPipeW(
        spec.pipe_name,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        65536,
        65536,
        0,
        &sa
    );
    if (g_pipe == INVALID_HANDLE_VALUE) {
        DWORD pipe_err = GetLastError();
        if (pipe_err == ERROR_ACCESS_DENIED || pipe_err == ERROR_PIPE_BUSY) {
            const char *collision_msg = "pipe name already in use by another holder (collision); refusing to start";
            send_error_msg(collision_msg);
            helper_stderr_fail("named_pipe", collision_msg, pipe_err, 16);
        } else {
            send_error_msg("CreateNamedPipeW failed (name collision or permission error)");
            helper_stderr_fail("named_pipe", "CreateNamedPipeW failed (name collision or permission error)", pipe_err, 16);
        }
        goto cleanup_fail;
    }

    if (!verify_pipe_dacl_exact(g_pipe, user_sid)) {
        send_error_msg("Named pipe DACL read-back verification failed");
        helper_stderr_fail("pipe_dacl", "named pipe DACL read-back verification failed", GetLastError(), 17);
        goto cleanup_fail;
    }

    if (!write_token_atomic_owner_only(spec.token_path, spec.token_data, spec.token_len, &sa)) {
        send_error_msg("Failed to write owner-only cdp.token file");
        helper_stderr_fail("cdp_token", holder_dir_fail_reason, holder_dir_fail_win32, 15);
        goto cleanup_fail;
    }
    SecureZeroMemory(spec.token_data, spec.token_len);

    if (!launch_browser_with_pipes(
            &spec,
            &g_browser_write,
            &g_browser_read,
            &g_browser_proc,
            &browser_pid,
            &browser_ticks,
            &g_job)) {
        send_error_msg("Failed to launch Chromium with inherited --remote-debugging-io-pipes");
        helper_stderr_fail("browser_launch", "failed to launch Chromium with inherited --remote-debugging-io-pipes", GetLastError(), 18);
        goto cleanup_fail;
    }

    free_launch_spec(&spec);
    LocalFree(sd);
    LocalFree(user_sid_str);
    free(user_sid);
    sd = NULL;
    user_sid_str = NULL;
    user_sid = NULL;

    char ready_json[256];
    _snprintf(
        ready_json,
        sizeof(ready_json),
        "{\"ok\":true,\"browser_pid\":%lu,\"browser_start_time\":\"%llu\"}",
        (unsigned long)browser_pid,
        (unsigned long long)browser_ticks
    );
    if (!send_frame(FRAME_READY, (const uint8_t *)ready_json, (uint32_t)strlen(ready_json))) {
        goto shutdown_now;
    }

    t_browser = CreateThread(NULL, 0, browser_reader_thread, NULL, 0, NULL);
    t_pipe = CreateThread(NULL, 0, pipe_server_thread, NULL, 0, NULL);

    /* Main stdin command loop from the Node pipe-holder. */
    for (;;) {
        uint8_t hdr[5];
        if (!read_exact(h_in, hdr, 5)) break;
        uint8_t type = hdr[0];
        uint32_t len = ((uint32_t)hdr[1] << 24) | ((uint32_t)hdr[2] << 16) |
                       ((uint32_t)hdr[3] << 8) | (uint32_t)hdr[4];
        if (len > MAX_FRAME_LEN) break;

        uint8_t *payload = NULL;
        if (len > 0) {
            payload = (uint8_t *)malloc(len);
            if (!payload || !read_exact(h_in, payload, len)) {
                free(payload);
                break;
            }
        }

        if (type == FRAME_BROWSER_DATA) {
            if (len > 0 && g_browser_write != INVALID_HANDLE_VALUE) {
                write_exact(g_browser_write, payload, len);
            }
        } else if (type == FRAME_CLIENT_DATA) {
            if (len > 0 && InterlockedCompareExchange(&g_client_connected, 1, 1) == 1) {
                EnterCriticalSection(&g_client_lock);
                if (InterlockedCompareExchange(&g_client_connected, 1, 1) == 1) {
                    if (!write_pipe_overlapped(payload, len)) {
                        InterlockedExchange(&g_client_connected, 0);
                        CancelIoEx(g_pipe, NULL);
                        DisconnectNamedPipe(g_pipe);
                    }
                }
                LeaveCriticalSection(&g_client_lock);
            }
        } else if (type == FRAME_CLIENT_CLOSE) {
            /* Q2: ignore a close aimed at an older client. */
            EnterCriticalSection(&g_client_lock);
            if (len == 4 && payload &&
                get_u32_be(payload) == (uint32_t)InterlockedCompareExchange(&g_current_client_id, 0, 0) &&
                InterlockedCompareExchange(&g_client_connected, 1, 1) == 1) {
                InterlockedExchange(&g_client_connected, 0);
                CancelIoEx(g_pipe, NULL);
                DisconnectNamedPipe(g_pipe);
            }
            LeaveCriticalSection(&g_client_lock);
        } else if (type == FRAME_SHUTDOWN) {
            free(payload);
            break;
        }
        free(payload);
    }

shutdown_now:
    SetEvent(g_shutdown_event);
    if (g_pipe != INVALID_HANDLE_VALUE) {
        CancelIoEx(g_pipe, NULL);
        DisconnectNamedPipe(g_pipe);
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
    }
    if (g_browser_write != INVALID_HANDLE_VALUE) CloseHandle(g_browser_write);
    if (g_browser_read != INVALID_HANDLE_VALUE) CloseHandle(g_browser_read);
    if (g_job) CloseHandle(g_job);
    if (t_pipe) {
        WaitForSingleObject(t_pipe, 2000);
        CloseHandle(t_pipe);
    }
    if (t_browser) {
        WaitForSingleObject(t_browser, 2000);
        CloseHandle(t_browser);
    }
    if (g_browser_proc) CloseHandle(g_browser_proc);
    CloseHandle(g_shutdown_event);
    DeleteCriticalSection(&g_client_lock);
    DeleteCriticalSection(&g_stdout_lock);
    return 0;

cleanup_fail:
    if (g_pipe != INVALID_HANDLE_VALUE) CloseHandle(g_pipe);
    if (sd) LocalFree(sd);
    if (user_sid_str) LocalFree(user_sid_str);
    if (user_sid) free(user_sid);
    free_launch_spec(&spec);
    return g_fail_exit_code;
}
