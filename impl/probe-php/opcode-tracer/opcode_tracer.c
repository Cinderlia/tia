/* tia_flow: a separate runtime flow probe.
 *
 * It is deliberately independent from opcode_tracer: its own header
 * (X-TIA-Flow), its own base directory (/tmp/tia-flows), its own file names.
 * It answers one question: where does the request's tag go at runtime?
 *
 * Per request it writes:
 *   - hit=call  : an internal function call whose argument carries the tag
 *   - hit=echo  : an echo/print whose value carries the tag
 *   - hit=return: a user function returning a value that carries the tag
 *   - call/echo : optional per-opcode lines when verbose=1
 *   - #summary  : opcodes / calls / echoes / hits
 *
 * Config (plain text, no JSON):
 *   <base>/<id>/config.txt
 *     tag=<the tag of this request>
 *     verbose=0|1
 *     max_value=300
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "ext/standard/info.h"
#include "SAPI.h"
#include "Zend/zend.h"
#include "Zend/zend_execute.h"
#include "Zend/zend_compile.h"

#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <limits.h>

#include "php_opcode_tracer.h"

#ifndef PHP_TIA_FLOW_VERSION
#define PHP_TIA_FLOW_VERSION "1.0.0"
#endif

#define FLOW_HEADER "HTTP_X_TIA_FLOW"
#define FLOW_BASE_ENV "TIA_FLOW_BASE"
#define FLOW_BASE_DEFAULT "/tmp/tia-flows"
#define FLOW_ID_LEN 12
#define FLOW_DEFAULT_VALUE 400
#define FLOW_MAX_ARRAY 64

typedef struct {
    char tag[16384];
    int verbose;
    long max_value;
} flow_config;

static flow_config flow_cfg;
static FILE *flow_fp = NULL;
static int flow_checked = 0;
static int flow_active = 0;
static zend_long flow_opcodes = 0;
static zend_long flow_calls = 0;
static zend_long flow_echoes = 0;
static zend_long flow_hits = 0;
static void (*flow_prev_internal)(zend_execute_data *, zval *) = NULL;

static void flow_reset(void)
{
    flow_cfg.tag[0] = '\0';
    flow_cfg.verbose = 0;
    flow_cfg.max_value = FLOW_DEFAULT_VALUE;
    if (flow_fp != NULL) {
        fclose(flow_fp);
        flow_fp = NULL;
    }
    flow_checked = 0;
    flow_active = 0;
    flow_opcodes = 0;
    flow_calls = 0;
    flow_echoes = 0;
    flow_hits = 0;
}

static int flow_id_ok(const char *id)
{
    size_t i;
    if (id == NULL || strlen(id) != FLOW_ID_LEN) {
        return 0;
    }
    for (i = 0; i < FLOW_ID_LEN; i++) {
        if (!((id[i] >= 'a' && id[i] <= 'z') || (id[i] >= '0' && id[i] <= '9'))) {
            return 0;
        }
    }
    return 1;
}

static const char *flow_base(void)
{
    const char *env = getenv(FLOW_BASE_ENV);
    return (env != NULL && *env != '\0') ? env : FLOW_BASE_DEFAULT;
}

static char *flow_header(void)
{
    char *env = sapi_getenv(FLOW_HEADER, sizeof(FLOW_HEADER) - 1);
    zval *server;
    zval *found;

    if (env != NULL && *env != '\0') {
        return env;
    }
    if (env != NULL) {
        efree(env);
    }
    server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (server != NULL && Z_TYPE_P(server) == IS_ARRAY &&
        (found = zend_hash_str_find(Z_ARRVAL_P(server),
            FLOW_HEADER, sizeof(FLOW_HEADER) - 1)) != NULL &&
        Z_TYPE_P(found) == IS_STRING) {
        return estrdup(Z_STRVAL_P(found));
    }
    return NULL;
}

static void flow_config_load(const char *path)
{
    FILE *fp = fopen(path, "r");
    char line[512];
    if (fp == NULL) {
        return;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq = strchr(line, '=');
        char *key;
        char *value;
        char *nl;
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        key = line;
        value = eq + 1;
        nl = strpbrk(value, "\r\n");
        if (nl != NULL) {
            *nl = '\0';
        }
        while (*key == ' ' || *key == '\t') {
            key++;
        }
        while (*value == ' ' || *value == '\t') {
            value++;
        }
        if (strcmp(key, "tag") == 0) {
            snprintf(flow_cfg.tag, sizeof(flow_cfg.tag), "%s", value);
        } else if (strcmp(key, "verbose") == 0) {
            flow_cfg.verbose = atoi(value) != 0;
        } else if (strcmp(key, "max_value") == 0) {
            long n = atol(value);
            if (n > 0 && n < 4000) {
                flow_cfg.max_value = n;
            }
        }
    }
    fclose(fp);
}

static void flow_ensure(void)
{
    char base[PATH_MAX];
    char dir[PATH_MAX];
    char config[PATH_MAX];
    char path[PATH_MAX];
    char *id;
    struct timeval tv;
    const char *dir_env;

    if (flow_checked) {
        return;
    }
    flow_checked = 1;
    id = flow_header();
    if (id == NULL || !flow_id_ok(id)) {
        if (id != NULL) {
            efree(id);
        }
        return;
    }
    dir_env = flow_base();
    snprintf(base, sizeof(base), "%s", dir_env);
    snprintf(dir, sizeof(dir), "%s/%s", base, id);
    mkdir(base, 0777);
    chmod(base, 0777);
    mkdir(dir, 0777);
    chmod(dir, 0777);
    snprintf(config, sizeof(config), "%s/config.txt", dir);
    flow_config_load(config);
    gettimeofday(&tv, NULL);
    snprintf(path, sizeof(path), "%s/flow-%d-%ld_%06ld.log",
        dir, (int)getpid(), (long)tv.tv_sec, (long)tv.tv_usec);
    flow_fp = fopen(path, "w");
    flow_active = flow_fp != NULL;
    if (flow_fp != NULL) {
        setbuf(flow_fp, NULL);
    }
    efree(id);
}

static void flow_log(const char *kind, const char *fmt, ...)
{
    va_list args;
    if (flow_fp == NULL) {
        return;
    }
    fprintf(flow_fp, "%s ", kind);
    va_start(args, fmt);
    vfprintf(flow_fp, fmt, args);
    va_end(args);
    fprintf(flow_fp, "\n");
}

static const char *flow_escaped(const char *value, size_t length, char *out, size_t out_size)
{
    size_t i;
    size_t used = 0;
    for (i = 0; i < length && used + 2 < out_size; i++) {
        unsigned char c = (unsigned char)value[i];
        if (c == '"' || c == '\\') {
            out[used++] = '\\';
            out[used++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            out[used++] = ' ';
        } else if (c < 0x20 || c == 0x7f) {
            out[used++] = '.';
        } else {
            out[used++] = (char)c;
        }
    }
    out[used] = '\0';
    return out;
}

static int flow_memcontains(const char *haystack, size_t haystack_len,
    const char *needle, size_t needle_len)
{
    size_t i;
    if (needle_len == 0 || haystack_len < needle_len) {
        return 0;
    }
    for (i = 0; i + needle_len <= haystack_len; i++) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static const char *tags_find(const char *spec, const char *hay, size_t hay_len)
{
    const char *p = spec;
    if (p == NULL || *p == 0) {
        return NULL;
    }
    while (*p != 0) {
        const char *comma = strchr(p, 0x2c);
        size_t len = comma != NULL ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && len <= hay_len) {
            const char *hit = zend_memnstr(hay, p, len, hay + hay_len);
            if (hit != NULL) {
                return hit;
            }
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }
    return NULL;
}

static int tags_match(const char *spec, const char *hay, size_t hay_len)
{
    return tags_find(spec, hay, hay_len) != NULL;
}

static int flow_zval_has_tag(zval *zv);

static int flow_array_has_tag(zval *zv)
{
    zval *entry;
    int seen = 0;
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(zv), entry) {
        if (seen++ >= FLOW_MAX_ARRAY) {
            break;
        }
        if (Z_TYPE_P(entry) == IS_STRING &&
            tags_match(flow_cfg.tag, Z_STRVAL_P(entry), Z_STRLEN_P(entry))) {
            return 1;
        }
    } ZEND_HASH_FOREACH_END();
    return 0;
}

static int flow_zval_has_tag(zval *zv)
{
    if (zv == NULL || flow_cfg.tag[0] == '\0') {
        return 0;
    }
    switch (Z_TYPE_P(zv)) {
    case IS_STRING:
        return tags_match(flow_cfg.tag, Z_STRVAL_P(zv), Z_STRLEN_P(zv));
    case IS_ARRAY:
        return flow_array_has_tag(zv);
    default:
        return 0;
    }
}

static void flow_render(zval *zv, char *out, size_t out_size)
{
    if (zv == NULL) {
        snprintf(out, out_size, "null");
        return;
    }
    switch (Z_TYPE_P(zv)) {
    case IS_STRING: {
        char escaped[1024];
        size_t length = Z_STRLEN_P(zv);
        size_t take = length < (size_t)flow_cfg.max_value ? length : (size_t)flow_cfg.max_value;
        snprintf(out, out_size, "\"%s\"%s",
            flow_escaped(Z_STRVAL_P(zv), take, escaped, sizeof(escaped)),
            take < length ? "..." : "");
        break;
    }
    case IS_LONG:
        snprintf(out, out_size, "%ld", Z_LVAL_P(zv));
        break;
    case IS_DOUBLE:
        snprintf(out, out_size, "%.6g", Z_DVAL_P(zv));
        break;
    case IS_TRUE:
        snprintf(out, out_size, "true");
        break;
    case IS_FALSE:
        snprintf(out, out_size, "false");
        break;
    case IS_NULL:
        snprintf(out, out_size, "null");
        break;
    case IS_ARRAY:
        snprintf(out, out_size, "array(%d)",
            zend_hash_num_elements(Z_ARRVAL_P(zv)));
        break;
    case IS_OBJECT: {
        zend_class_entry *ce = Z_OBJCE_P(zv);
        snprintf(out, out_size, "object(%s)", ce != NULL ? ZSTR_VAL(ce->name) : "?");
        break;
    }
    default:
        snprintf(out, out_size, "type(%d)", Z_TYPE_P(zv));
        break;
    }
}

static void flow_caller(zend_execute_data *execute_data, char *out, size_t out_size)
{
    zend_execute_data *prev = execute_data != NULL ? execute_data->prev_execute_data : NULL;
    out[0] = '\0';
    if (prev == NULL || prev->func == NULL || prev->opline == NULL) {
        snprintf(out, out_size, "-");
        return;
    }
    if (ZEND_USER_CODE(prev->func->type)) {
        snprintf(out, out_size, "%s:%d",
            ZSTR_VAL(prev->func->op_array.filename), prev->opline->lineno);
    } else {
        snprintf(out, out_size, "internal:%s", ZSTR_VAL(prev->func->common.function_name));
    }
}

static zval *flow_operand(zend_execute_data *execute_data, const zend_op *opline, int which)
{
    uint8_t type = which == 0 ? opline->op1_type : opline->op2_type;
    if (type == IS_CV || type == IS_TMP_VAR || type == IS_VAR) {
        return EX_VAR(which == 0 ? opline->op1.var : opline->op2.var);
    }
    if (type == IS_CONST) {
        return RT_CONSTANT(opline, which == 0 ? opline->op1 : opline->op2);
    }
    return NULL;
}


static void flow_stack(zend_execute_data *frame, char *out, size_t out_size)
{
    zend_execute_data *cursor = frame;
    size_t used = 0;
    int depth = 0;
    out[0] = '\0';
    while (cursor != NULL && depth < 48) {
        const char *name = "-";
        char where[PATH_MAX + 32];
        snprintf(where, sizeof(where), "?");
        if (cursor->func != NULL) {
            if (cursor->func->common.function_name != NULL) {
                name = ZSTR_VAL(cursor->func->common.function_name);
            } else if (ZEND_USER_CODE(cursor->func->type)) {
                name = "{main}";
            } else {
                name = "{internal}";
            }
        }
        if (cursor->opline != NULL && cursor->func != NULL &&
            ZEND_USER_CODE(cursor->func->type)) {
            snprintf(where, sizeof(where), "%s:%d",
                ZSTR_VAL(cursor->func->op_array.filename), cursor->opline->lineno);
        }
        used += (size_t)snprintf(out + used, out_size > used ? out_size - used : 0,
            "%s%s@%s", used > 0 ? " > " : "", name, where);
        if (used >= out_size) {
            break;
        }
        cursor = cursor->prev_execute_data;
        depth++;
    }
}

static void flow_note_hit(const char *kind, const char *func, int arg,
    zval *value, zend_execute_data *frame)
{
    char rendered[2048];
    char stack[8192];
    flow_hits++;
    flow_render(value, rendered, sizeof(rendered));
    flow_stack(frame, stack, sizeof(stack));
    if (flow_fp != NULL) {
        if (strcmp(kind, "call") == 0) {
            fprintf(flow_fp, "hit=call func=%s arg=%d value=%s stack=%s\n",
                func != NULL ? func : "-", arg, rendered, stack);
        } else if (strcmp(kind, "call_return") == 0) {
            fprintf(flow_fp, "hit=return func=%s value=%s stack=%s\n",
                func != NULL ? func : "-", rendered, stack);
        } else {
            fprintf(flow_fp, "hit=%s value=%s stack=%s\n", kind, rendered, stack);
        }
    }
}

static int flow_opcode_handler(zend_execute_data *execute_data)
{
    const zend_op *opline;
    zval *operand;
    const char *file;
    long line;

    flow_ensure();
    if (!flow_active || flow_fp == NULL || execute_data == NULL ||
        execute_data->opline == NULL || execute_data->func == NULL) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    flow_opcodes++;
    opline = execute_data->opline;
    if (!ZEND_USER_CODE(execute_data->func->type)) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    file = ZSTR_VAL(execute_data->func->op_array.filename);
    line = (long)opline->lineno;
    if (opline->opcode == ZEND_ECHO) {
        flow_echoes++;
        operand = flow_operand(execute_data, opline, 0);
        if (flow_cfg.verbose) {
            char rendered[2048];
            flow_render(operand, rendered, sizeof(rendered));
            flow_log("echo", "file=%s:%ld value=%s", file, line, rendered);
        }
        if (flow_zval_has_tag(operand)) {
            flow_note_hit("echo", "-", 0, operand, execute_data);
        }
    } else if (opline->opcode == ZEND_RETURN) {
        operand = flow_operand(execute_data, opline, 0);
        if (flow_zval_has_tag(operand)) {
            flow_note_hit("return", ZSTR_VAL(execute_data->func->common.function_name),
                0, operand, execute_data);
        }
    }
    return ZEND_USER_OPCODE_DISPATCH;
}

static void flow_execute_internal(zend_execute_data *execute_data, zval *return_value)
{
    const char *funcname;
    uint32_t argc = 0;
    uint32_t i;
    char caller[PATH_MAX + 32];

    flow_ensure();
    if (flow_active && flow_fp != NULL && execute_data != NULL && execute_data->func != NULL) {
        flow_calls++;
        funcname = execute_data->func->common.function_name != NULL
            ? ZSTR_VAL(execute_data->func->common.function_name) : "-";
        argc = ZEND_CALL_NUM_ARGS(execute_data);
        flow_caller(execute_data, caller, sizeof(caller));
        if (flow_cfg.verbose) {
            flow_log("call", "func=%s argc=%u caller=%s", funcname, argc, caller);
        }
        for (i = 0; i < argc; i++) {
            zval *argument = ZEND_CALL_ARG(execute_data, i + 1);
            if (flow_zval_has_tag(argument)) {
                flow_note_hit("call", funcname, (int)i + 1, argument, execute_data);
            }
        }
    }
    if (flow_prev_internal != NULL) {
        flow_prev_internal(execute_data, return_value);
    } else {
        execute_internal(execute_data, return_value);
    }
    if (flow_active && flow_fp != NULL && return_value != NULL &&
        flow_zval_has_tag(return_value)) {
        flow_note_hit("call_return", execute_data->func->common.function_name != NULL
            ? ZSTR_VAL(execute_data->func->common.function_name) : "-", 0,
            return_value, execute_data);
    }
}


PHP_MINIT_FUNCTION(tia_flow)
{
    flow_prev_internal = zend_execute_internal;
    zend_execute_internal = flow_execute_internal;
    return SUCCESS;
}

PHP_RINIT_FUNCTION(tia_flow)
{
    flow_reset();
    return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(tia_flow)
{
    if (flow_fp != NULL) {
        flow_log("#summary", "opcodes=%ld calls=%ld echoes=%ld hits=%ld",
            (long)flow_opcodes, (long)flow_calls, (long)flow_echoes, (long)flow_hits);
        fclose(flow_fp);
        flow_fp = NULL;
    }
    flow_active = 0;
    return SUCCESS;
}

PHP_MINFO_FUNCTION(tia_flow)
{
    php_info_print_table_start();
    php_info_print_table_header(2, "tia_flow support", "enabled");
    php_info_print_table_row(2, "Version", PHP_TIA_FLOW_VERSION);
    php_info_print_table_row(2, "Probe header", "X-TIA-Flow");
    php_info_print_table_row(2, "Probe base", FLOW_BASE_DEFAULT);
    php_info_print_table_end();
}



/*
 * Directed opcode tracer for PHP 8.4.
 *
 * The tracer is armed by writing a small flat JSON config to a fixed path
 * (default /tmp/trace_query.json, override with TRACE_QUERY_CONFIG).  The
 * config is read once per request in RINIT and the trace is written to
 * <TRACE_OUTPUT_DIR>/<output>.  The file is truncated at request start and
 * closed at request shutdown, so multiple workers never share a trace file.
 *
 * Directed filters:
 *   file       exact path (realpath compare) or a path suffix
 *   line_from  first source line to keep (0 = no lower bound)
 *   line_to    last source line to keep (0 = no upper bound)
 *   function   keep only opcodes whose enclosing function name contains this
 *   max_depth  keep only frames with at most this many parent frames (0 = any)
 *   max_lines  hard cap on emitted lines (0 = 200000)
 *   exclude    comma separated opcode names to drop
 *   output     trace file name (letters, digits, dot, dash, underscore)
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "php_ini.h"
#include "SAPI.h"
#include "ext/standard/info.h"
#include "php_opcode_tracer.h"
#include "zend_execute.h"
#include "zend_vm.h"
#include "zend_vm_opcodes.h"
#include <limits.h>
#include <unistd.h>
#include <sys/time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifndef ZEND_VM_LAST_OPCODE
#define ZEND_VM_LAST_OPCODE 255
#endif

#define TRACE_DEFAULT_CONFIG "/tmp/trace_query.json"
#define TRACE_DEFAULT_DIR "/tmp/trace"
#define TRACE_DEFAULT_MAX_LINES 200000
#define TRACE_DEFAULT_EXCLUDE "NOP,EXT_STMT,EXT_FCALL_BEGIN,EXT_FCALL_END,EXT_NOP,TICKS"
#define TRACE_MAX_STRING 4096
#define TRACE_MAX_TARGETS 16
#define TRACE_PROBE_ENV "TIA_TRACE_PROBE_BASE"
#define TRACE_PROBE_DEFAULT_BASE "/tmp/tia-traces"
#define TRACE_PROBE_HEADER "HTTP_X_TIA_TRACE"
#define TRACE_PROBE_ID_LEN 12
#define TRACE_DEBUG_LOG "/tmp/opcode_tracer_debug.log"

static void trace_debug(const char *fmt, ...)
{
    va_list ap;
    FILE *f = fopen(TRACE_DEBUG_LOG, "a");
    if (!f) {
        return;
    }
    chmod(TRACE_DEBUG_LOG, 0666);
    fprintf(f, "[%d] ", (int) getpid());
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fprintf(f, "\n");
    fclose(f);
}

typedef struct {
    char file[PATH_MAX];
    char function[256];
    long line_from;
    long line_to;
} trace_target;

typedef struct {
    char function[256];
    char exclude[512];
    char output[256];
    long max_depth;
    long max_lines;
    int all_mode;
    int dbg;
    int skip_render;
    int skip_realpath;
    int skip_branch;
    char tag[16384];
    trace_target targets[TRACE_MAX_TARGETS];
    int target_count;
} trace_config;

static FILE *trace_fp = NULL;
static trace_config trace_cfg;
static long trace_lines = 0;
static zend_bool trace_truncated = 0;
static zend_bool trace_checked = 0;
static zend_bool trace_active = 0;
/* Superglobal reads seen in this request, keyed by "file:line" so a loop does
 * not repeat the same source anchor. */
static HashTable trace_sources;

static void trace_config_reset(trace_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->max_lines = TRACE_DEFAULT_MAX_LINES;
    snprintf(cfg->exclude, sizeof(cfg->exclude), "%s", TRACE_DEFAULT_EXCLUDE);
}

/* --- flat JSON helpers ------------------------------------------------- */

static const char *json_find_key(const char *json, const char *key)
{
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *p = strstr(json, pattern);
    if (!p) {
        return NULL;
    }
    p += strlen(pattern);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (*p != ':') {
        return NULL;
    }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

static int json_get_string(const char *json, const char *key, char *out, size_t out_size)
{
    const char *p = json_find_key(json, key);
    if (!p || *p != '"' || out_size == 0) {
        return 0;
    }
    p++;
    size_t pos = 0;
    while (*p && *p != '"' && pos + 1 < out_size) {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
                case 'n': out[pos++] = '\n'; break;
                case 't': out[pos++] = '\t'; break;
                case 'r': out[pos++] = '\r'; break;
                default: out[pos++] = *p; break;
            }
            p++;
            continue;
        }
        out[pos++] = *p++;
    }
    out[pos] = '\0';
    return 1;
}

static long json_get_long(const char *json, const char *key, long fallback)
{
    const char *p = json_find_key(json, key);
    if (!p) {
        return fallback;
    }
    char *end = NULL;
    long value = strtol(p, &end, 10);
    return end == p ? fallback : value;
}

static int valid_output_name(const char *name)
{
    if (!*name || strlen(name) >= 200) {
        return 0;
    }
    if (strstr(name, "..") != NULL || strchr(name, '/') != NULL) {
        return 0;
    }
    for (const char *p = name; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) {
            return 0;
        }
    }
    return 1;
}

static void trace_config_load(trace_config *cfg, const char *path, long default_max_lines)
{
    char buf[TRACE_MAX_STRING];
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return;
    }
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';

    /* A list of targets wins; otherwise fall back to a single file/range. */
    const char *arr = json_find_key(buf, "targets");
    if (arr && *arr == '[') {
        const char *p = arr + 1;
        while (cfg->target_count < TRACE_MAX_TARGETS) {
            const char *open = strchr(p, '{');
            if (!open) {
                break;
            }
            const char *close = strchr(open, '}');
            if (!close) {
                break;
            }
            size_t item_len = (size_t)(close - open + 1);
            if (item_len >= TRACE_MAX_STRING) {
                item_len = TRACE_MAX_STRING - 1;
            }
            char item[TRACE_MAX_STRING];
            memcpy(item, open, item_len);
            item[item_len] = '\0';
            trace_target *t = &cfg->targets[cfg->target_count];
            if (json_get_string(item, "file", t->file, sizeof(t->file)) && t->file[0]) {
                json_get_string(item, "function", t->function, sizeof(t->function));
                t->line_from = json_get_long(item, "line_from", 0);
                t->line_to = json_get_long(item, "line_to", 0);
                if (t->line_from == 0 && t->line_to == 0) {
                    long one = json_get_long(item, "line", 0);
                    if (one > 0) {
                        t->line_from = one;
                        t->line_to = one;
                    }
                }
                cfg->target_count++;
            }
            p = close + 1;
        }
    }
    if (cfg->target_count == 0) {
        trace_target *t = &cfg->targets[0];
        if (json_get_string(buf, "file", t->file, sizeof(t->file)) && t->file[0]) {
            json_get_string(buf, "function", t->function, sizeof(t->function));
            t->line_from = json_get_long(buf, "line_from", 0);
            t->line_to = json_get_long(buf, "line_to", 0);
            cfg->target_count = 1;
        }
    }
    json_get_string(buf, "exclude", cfg->exclude, sizeof(cfg->exclude));
    if (!cfg->exclude[0]) {
        snprintf(cfg->exclude, sizeof(cfg->exclude), "%s", TRACE_DEFAULT_EXCLUDE);
    }
    json_get_string(buf, "output", cfg->output, sizeof(cfg->output));
    cfg->max_depth = json_get_long(buf, "max_depth", 0);
    cfg->all_mode = (int) json_get_long(buf, "all", 0);
    cfg->dbg = (int) json_get_long(buf, "dbg", 0);
    cfg->skip_render = (int) json_get_long(buf, "skip_render", 0);
    cfg->skip_realpath = (int) json_get_long(buf, "skip_realpath", 0);
    cfg->skip_branch = (int) json_get_long(buf, "skip_branch", 0);
    json_get_string(buf, "tag", cfg->tag, sizeof(cfg->tag));
    cfg->max_lines = json_get_long(buf, "max_lines", default_max_lines);
    /* A zero cap means unlimited: the probe traces one request and the
     * business code of a large application starts far beyond 200k lines. */
    if (cfg->max_lines < 0) {
        cfg->max_lines = default_max_lines;
    }
}

/* --- per-request probe routing ---------------------------------------- */

static char *trace_probe_header(void)
{
    zval *server;
    zval *found;
    char *env;

    /* The SAPI environment is populated before the first opcode runs, while
     * the auto-globals may still be empty at that point. */
    env = sapi_getenv(TRACE_PROBE_HEADER, sizeof(TRACE_PROBE_HEADER) - 1);
    if (env != NULL && env[0] != '\0') {
        return env;
    }
    if (env != NULL) {
        efree(env);
    }
    server = &PG(http_globals)[TRACK_VARS_SERVER];
    if (server != NULL && Z_TYPE_P(server) == IS_ARRAY &&
        (found = zend_hash_str_find(Z_ARRVAL_P(server),
            TRACE_PROBE_HEADER, sizeof(TRACE_PROBE_HEADER) - 1)) != NULL &&
        Z_TYPE_P(found) == IS_STRING) {
        return estrdup(Z_STRVAL_P(found));
    }
    return NULL;
}

static int trace_valid_id(const char *id)
{
    size_t i;
    size_t len;
    if (id == NULL) {
        return 0;
    }
    len = strlen(id);
    if (len != TRACE_PROBE_ID_LEN) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) {
            return 0;
        }
    }
    return 1;
}

static void trace_probe_base(char *out, size_t out_size)
{
    char *env = sapi_getenv(TRACE_PROBE_ENV, sizeof(TRACE_PROBE_ENV) - 1);
    if (env != NULL && env[0] != '\0') {
        snprintf(out, out_size, "%s", env);
        efree(env);
    } else {
        snprintf(out, out_size, "%s", TRACE_PROBE_DEFAULT_BASE);
    }
}

/* PHP_RINIT runs before the server variables exist, so the header can only be
 * read once the first opcode executes.  A probe request reads its config from
 * <base>/<id>/config.json and writes trace-<pid>-<usec>.log there; a request
 * without the header keeps the legacy single-config contract. */
static void trace_ensure_open(void)
{
    char base[PATH_MAX];
    char dir[PATH_MAX];
    char config[PATH_MAX];
    char path[PATH_MAX];
    char *id;
    struct timeval tv;
    const char *outdir;

    if (trace_checked) {
        return;
    }
    trace_checked = 1;
    trace_debug("ensure uri=%s", SG(request_info).request_uri ? SG(request_info).request_uri : "");
    id = trace_probe_header();
    trace_debug("header id=%s", id ? id : "(none)");
    if (id != NULL && trace_valid_id(id)) {
        trace_probe_base(base, sizeof(base));
        mkdir(base, 0777);
        chmod(base, 0777);
        snprintf(dir, sizeof(dir), "%s/%s", base, id);
        mkdir(dir, 0777);
        chmod(dir, 0777);
        snprintf(config, sizeof(config), "%s/config.json", dir);
        trace_config_reset(&trace_cfg);
        trace_config_load(&trace_cfg, config, 0);
        trace_debug("probe cfg=%s targets=%d output=%s", config, trace_cfg.target_count, trace_cfg.output);
        gettimeofday(&tv, NULL);
        snprintf(path, sizeof(path), "%s/trace-%d-%ld_%06ld.log",
            dir, (int)getpid(), (long)tv.tv_sec, (long)tv.tv_usec);
        trace_fp = fopen(path, "w");
        trace_debug("open path=%s ok=%d", path, trace_fp != NULL);
        trace_active = trace_fp != NULL;
        if (trace_fp) {
            setbuf(trace_fp, NULL);
        }
        efree(id);
        return;
    }
    if (id != NULL) {
        efree(id);
    }
    {
        const char *env_path = getenv("TRACE_QUERY_CONFIG");
        const char *fixed = (env_path && *env_path) ? env_path : TRACE_DEFAULT_CONFIG;
        trace_config_reset(&trace_cfg);
        trace_config_load(&trace_cfg, fixed, TRACE_DEFAULT_MAX_LINES);
        trace_debug("legacy cfg=%s targets=%d output=%s", fixed, trace_cfg.target_count, trace_cfg.output);
        if (!trace_cfg.output[0] || !valid_output_name(trace_cfg.output)) {
            return;
        }
        outdir = getenv("TRACE_OUTPUT_DIR");
        if (outdir == NULL || *outdir == '\0') {
            outdir = TRACE_DEFAULT_DIR;
        }
        mkdir(outdir, 0777);
        snprintf(path, sizeof(path), "%s/%s", outdir, trace_cfg.output);
        trace_fp = fopen(path, "w");
        trace_debug("open path=%s ok=%d", path, trace_fp != NULL);
        trace_active = trace_fp != NULL;
        if (trace_fp) {
            setbuf(trace_fp, NULL);
        }
    }
}

static int trace_opcode_excluded(const char *opname)
{
    const char *p = trace_cfg.exclude;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && strlen(opname) == len && strncmp(p, opname, len) == 0) {
            return 1;
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }
    return 0;
}

static int trace_file_matches(const char *path, const char *want)
{
    if (!want[0]) {
        return 1;
    }
    if (want[0] == '/') {
        return strcmp(path, want) == 0;
    }
    size_t path_len = strlen(path);
    size_t want_len = strlen(want);
    return path_len >= want_len && strcmp(path + path_len - want_len, want) == 0;
}

/* Return the index of the first configured target matching this opcode. */
static int trace_target_index(const char *path, long line, const char *funcname)
{
    int i;
    for (i = 0; i < trace_cfg.target_count; i++) {
        const trace_target *t = &trace_cfg.targets[i];
        if (!trace_file_matches(path, t->file)) {
            continue;
        }
        if (t->line_from > 0 && line < t->line_from) {
            continue;
        }
        if (t->line_to > 0 && line > t->line_to) {
            continue;
        }
        if (t->function[0]) {
            if (!funcname || strstr(funcname, t->function) == NULL) {
                continue;
            }
        }
        return i;
    }
    return -1;
}

static int trace_frame_depth(zend_execute_data *execute_data)
{
    int depth = 0;
    zend_execute_data *frame = execute_data->prev_execute_data;
    while (frame && depth < 1000) {
        if (frame->func && ZEND_USER_CODE(frame->func->type)) {
            depth++;
        }
        frame = frame->prev_execute_data;
    }
    return depth;
}

static zend_always_inline bool opcode_tracer_is_jump_opcode(zend_uchar opcode)
{
    return opcode == ZEND_JMP || opcode == ZEND_JMPZ || opcode == ZEND_JMPNZ;
}

static zend_always_inline long opcode_tracer_get_jump_target(
    const zend_op *base_opcodes,
    const zend_op *opline,
    long opidx
)
{
#if ZEND_USE_ABS_JMP_ADDR
    if (base_opcodes && opline->op2.jmp_addr) {
        return (long)(opline->op2.jmp_addr - base_opcodes);
    }
    return -1;
#else
    (void) base_opcodes;
    return opidx + (long) opline->op2.jmp_offset + 1;
#endif
}

static void trace_render_value(char *buf, size_t n, zval *zv)
{
    if (n == 0) {
        return;
    }
    buf[0] = 0;
    if (zv == NULL) {
        return;
    }
    switch (Z_TYPE_P(zv)) {
        case IS_STRING: {
            size_t len = Z_STRLEN_P(zv);
            if (len > n - 1) {
                len = n - 1;
            }
            memcpy(buf, Z_STRVAL_P(zv), len);
            buf[len] = 0;
            break;
        }
        case IS_LONG:
            snprintf(buf, n, "long:%ld", (long) Z_LVAL_P(zv));
            break;
        case IS_DOUBLE:
            snprintf(buf, n, "double:%g", Z_DVAL_P(zv));
            break;
        case IS_TRUE:
            snprintf(buf, n, "bool:true");
            break;
        case IS_FALSE:
            snprintf(buf, n, "bool:false");
            break;
        case IS_NULL:
            snprintf(buf, n, "null");
            break;
        case IS_ARRAY:
            snprintf(buf, n, "array");
            break;
        default:
            snprintf(buf, n, "type:%d", (int) Z_TYPE_P(zv));
            break;
    }
    for (char *q = buf; *q != 0; q++) {
        if (*q == 10 || *q == 13) {
            *q = ' ';
        }
    }
}

static const char *trace_cv_superglobal_name(const zend_op_array *op_array, uint32_t var)
{
    if (op_array == NULL || op_array->vars == NULL) {
        return NULL;
    }
    uint32_t cv = var;
    if (cv >= (uint32_t) op_array->last_var) {
        cv = EX_VAR_TO_NUM(var);
    }
    if (cv >= (uint32_t) op_array->last_var) {
        return NULL;
    }
    const char *name = op_array->vars[cv] ? ZSTR_VAL(op_array->vars[cv]) : NULL;
    if (name == NULL) {
        return NULL;
    }
    if (strcmp(name, "_GET") == 0 || strcmp(name, "_POST") == 0 ||
        strcmp(name, "_REQUEST") == 0 || strcmp(name, "_COOKIE") == 0 ||
        strcmp(name, "_FILES") == 0 || strcmp(name, "_SERVER") == 0 ||
        strcmp(name, "_ENV") == 0 || strcmp(name, "_SESSION") == 0) {
        return name;
    }
    return NULL;
}

static zval *trace_const_zval(const zend_op_array *op_array, const zend_op *opline, znode_op op)
{
    (void) op_array;
    if (opline == NULL) {
        return NULL;
    }
#if ZEND_USE_ABS_CONST_ADDR
    return op.zv;
#else
    return RT_CONSTANT(opline, op);
#endif
}


/* Operands whose znode slot is not a runtime zval: jump targets, argument
 * numbers, try/catch offsets and the FAST_CALL / FAST_RET struct.  Rendering
 * them as zvals reads uninitialised memory and crashes the worker. */
static int trace_non_zval_operand(zend_uchar opcode, int op2)
{
    if (!op2) {
        switch (opcode) {
            case ZEND_JMP:
            case ZEND_FAST_CALL:
            case ZEND_FAST_RET:
            case ZEND_INIT_FCALL:
            case ZEND_RECV:
            case ZEND_RECV_INIT:
                return 1;
            default:
                return 0;
        }
    }
    switch (opcode) {
        case ZEND_JMP:
        case ZEND_JMPZ:
        case ZEND_JMPNZ:
        case ZEND_JMPZ_EX:
        case ZEND_JMPNZ_EX:
        case ZEND_JMP_SET:
        case ZEND_COALESCE:
        case ZEND_JMP_NULL:
        case ZEND_SWITCH_LONG:
        case ZEND_SWITCH_STRING:
        case ZEND_MATCH:
        case ZEND_FE_RESET_R:
        case ZEND_FE_RESET_RW:
        case ZEND_FE_FETCH_R:
        case ZEND_FE_FREE:
        case ZEND_FAST_RET:
        case ZEND_IN_ARRAY:
            return 1;
        default:
            return 0;
    }
}

static int trace_op2_special(const zend_op *opline)
{
    switch (opline->opcode) {
        case ZEND_INSTANCEOF:
        case ZEND_NEW:
        case ZEND_FETCH_CLASS:
        case ZEND_INIT_FCALL:
        case ZEND_INIT_FCALL_BY_NAME:
        case ZEND_INIT_METHOD_CALL:
        case ZEND_INIT_STATIC_METHOD_CALL:
        case ZEND_INIT_DYNAMIC_CALL:
        case ZEND_FETCH_CONSTANT:
        case ZEND_DEFINED:
            return opline->op2_type != IS_CONST;
        default:
            return 0;
    }
}

static int opcode_tracer_handler(zend_execute_data *execute_data)
{
    trace_ensure_open();
    if (!trace_fp || trace_truncated || !execute_data || !execute_data->opline) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    const zend_op *opline = execute_data->opline;
    const zend_op_array *op_array = NULL;
    const char *filename = NULL;
    if (execute_data->func && ZEND_USER_CODE(execute_data->func->type)) {
        op_array = &execute_data->func->op_array;
        filename = ZSTR_VAL(op_array->filename);
    }
    if (!filename || !execute_data->func) {
        return ZEND_USER_OPCODE_DISPATCH;
    }

    char resolved[PATH_MAX];
    const char *path_out = filename;
    if (!trace_cfg.skip_realpath && realpath(filename, resolved)) {
        path_out = resolved;
    }
    long line = (long) opline->lineno;
    const char *funcname = NULL;
    if (execute_data->func->common.function_name) {
        funcname = ZSTR_VAL(execute_data->func->common.function_name);
    }
    int target_index;
    if (trace_cfg.all_mode) {
        target_index = -1;
    } else {
        target_index = trace_target_index(path_out, line, funcname);
        if (target_index < 0) {
            return ZEND_USER_OPCODE_DISPATCH;
        }
    }
    int depth = trace_frame_depth(execute_data);
    if (trace_cfg.max_depth > 0 && depth > trace_cfg.max_depth) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    const char *opname = zend_get_opcode_name(opline->opcode);
    if (!opname) {
        opname = "UNKNOWN";
    }
    if (trace_opcode_excluded(opname)) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    if (trace_cfg.dbg) {
        trace_debug("T %s:%ld op=%s t1=%d t2=%d", path_out, line, opname,
            (int) opline->op1_type, (int) opline->op2_type);
    }

    if (trace_cfg.max_lines > 0 && trace_lines >= trace_cfg.max_lines) {
        fprintf(trace_fp, "#truncated max_lines=%ld\n", trace_cfg.max_lines);
        trace_truncated = 1;
        return ZEND_USER_OPCODE_DISPATCH;
    }

    long opidx = -1;
    if (op_array && op_array->opcodes) {
        opidx = (long)(opline - op_array->opcodes);
    }
    char o1[128] = {0}, o2[128] = {0}, res[64] = {0};
    if (trace_cfg.all_mode) {
        if (!trace_cfg.skip_render) {
            zval *zv = NULL;
            if (trace_cfg.dbg) trace_debug("R1 %s:%ld t=%d", path_out, line, (int) opline->op1_type);
            if (trace_non_zval_operand(opline->opcode, 0)) {
                snprintf(o1, sizeof(o1), "SPECIAL");
            } else if (opline->op1_type == IS_CV || opline->op1_type == IS_TMP_VAR || opline->op1_type == IS_VAR) {
                zv = EX_VAR(opline->op1.var);
            } else if (opline->op1_type == IS_CONST) {
                zv = trace_const_zval(op_array, opline, opline->op1);
            }
            trace_render_value(o1, sizeof(o1), zv);
            if (trace_cfg.dbg) trace_debug("R1done %s:%ld o1=%s", path_out, line, o1);
        }
    } else if (opline->op1_type == IS_CV) {
        int cv = opline->op1.var;
        if (op_array && op_array->vars && cv >= 0 && cv < (int) op_array->last_var) {
            snprintf(o1, sizeof(o1), "CV:%s", ZSTR_VAL(op_array->vars[cv]));
        } else {
            snprintf(o1, sizeof(o1), "CV:%d", cv);
        }
    } else if (opline->op1_type == IS_CONST) {
        snprintf(o1, sizeof(o1), "CONST:%u", (unsigned) opline->op1.constant);
    } else if (opline->op1_type == IS_TMP_VAR) {
        snprintf(o1, sizeof(o1), "TMP");
    } else if (opline->op1_type == IS_VAR) {
        snprintf(o1, sizeof(o1), "VAR");
    }
    if (trace_cfg.all_mode) {
        if (!trace_cfg.skip_render) {
            zval *zv = NULL;
            if (trace_cfg.dbg) trace_debug("R2 %s:%ld t=%d special=%d", path_out, line, (int) opline->op2_type, trace_op2_special(opline));
            if (trace_non_zval_operand(opline->opcode, 1) || trace_op2_special(opline)) {
                snprintf(o2, sizeof(o2), "SPECIAL");
            } else {
                if (opline->op2_type == IS_CV || opline->op2_type == IS_TMP_VAR || opline->op2_type == IS_VAR) {
                    zv = EX_VAR(opline->op2.var);
                } else if (opline->op2_type == IS_CONST) {
                    zv = trace_const_zval(op_array, opline, opline->op2);
                }
                trace_render_value(o2, sizeof(o2), zv);
            }
            if (trace_cfg.dbg) trace_debug("R2done %s:%ld o2=%s", path_out, line, o2);
        }
    } else if (opline->op2_type == IS_CV) {
        int cv = opline->op2.var;
        if (op_array && op_array->vars && cv >= 0 && cv < (int) op_array->last_var) {
            snprintf(o2, sizeof(o2), "CV:%s", ZSTR_VAL(op_array->vars[cv]));
        } else {
            snprintf(o2, sizeof(o2), "CV:%d", cv);
        }
    } else if (opline->op2_type == IS_CONST) {
        snprintf(o2, sizeof(o2), "CONST:%u", (unsigned) opline->op2.constant);
    } else if (opline->op2_type == IS_TMP_VAR) {
        snprintf(o2, sizeof(o2), "TMP");
    } else if (opline->op2_type == IS_VAR) {
        snprintf(o2, sizeof(o2), "VAR");
    }
    if (opline->result_type == IS_TMP_VAR) {
        snprintf(res, sizeof(res), "TMP");
    } else if (opline->result_type == IS_VAR) {
        snprintf(res, sizeof(res), "VAR");
    } else if (opline->result_type == IS_CV) {
        snprintf(res, sizeof(res), "CV");
    }

    char branch_buf[128];
    branch_buf[0] = '\0';
    long target_idx = -1;
    if (!trace_cfg.skip_branch && opcode_tracer_is_jump_opcode(opline->opcode)) {
#if ZEND_USE_ABS_JMP_ADDR
        target_idx = opcode_tracer_get_jump_target(op_array->opcodes, opline, opidx);
        if (target_idx >= 0) {
            snprintf(branch_buf, sizeof(branch_buf), "branch=%s:%ld", opname, target_idx);
        }
#else
        snprintf(branch_buf, sizeof(branch_buf), "branch=%s:%ld", opname, (long) opline->op2.jmp_offset);
        target_idx = opcode_tracer_get_jump_target(op_array->opcodes, opline, opidx);
#endif
    }

    if (trace_cfg.all_mode && trace_cfg.tag[0] != 0 &&
        (opline->opcode == ZEND_ECHO)) {
        zval *echo_val = NULL;
        if (opline->op1_type == IS_CV) {
            echo_val = EX_VAR(opline->op1.var);
        } else if (opline->op1_type == IS_TMP_VAR || opline->op1_type == IS_VAR) {
            echo_val = EX_VAR(opline->op1.var);
        } else if (opline->op1_type == IS_CONST) {
            echo_val = RT_CONSTANT(opline, opline->op1);
        }
        if (echo_val != NULL && Z_TYPE_P(echo_val) == IS_STRING) {
            const char *hay = Z_STRVAL_P(echo_val);
            size_t hay_len = Z_STRLEN_P(echo_val);
            const char *found = tags_find(trace_cfg.tag, hay, hay_len);
            if (found != NULL) {
                size_t offset = (size_t)(found - hay);
                size_t from = offset > 80 ? offset - 80 : 0;
                size_t to = offset + 80 < hay_len ? offset + 80 : hay_len;
                char snippet[256];
                size_t n = to - from;
                if (n > sizeof(snippet) - 1) n = sizeof(snippet) - 1;
                memcpy(snippet, hay + from, n);
                snippet[n] = 0;
                for (size_t k = 0; k < n; k++) {
                    if (snippet[k] == '\n' || snippet[k] == '\r' || snippet[k] == '|') snippet[k] = ' ';
                }
                fprintf(trace_fp, "%s:%ld | op=%s | pc=%ld | depth=%d | all=1 | sink=echo | off=%zu",
                        path_out, line, opname, opidx, depth, offset);
                if (funcname) fprintf(trace_fp, " | func=%s", funcname);
                fprintf(trace_fp, " | o1=%s\n", snippet);
                trace_lines++;
                return ZEND_USER_OPCODE_DISPATCH;
            }
        }
    }
    const char *source_name = NULL;
    if (trace_cfg.all_mode && trace_cfg.tag[0] != 0) {
        if (0 && opline->op1_type == IS_CV) {
            source_name = trace_cv_superglobal_name(op_array, opline->op1.var);
        }
        if (0 && source_name == NULL &&
            (opline->opcode == ZEND_FETCH_DIM_R || opline->opcode == ZEND_FETCH_DIM_IS ||
             opline->opcode == ZEND_ASSIGN_DIM) &&
            opline->op1_type == IS_CV) {
            source_name = trace_cv_superglobal_name(op_array, opline->op1.var);
        }
        if (source_name == NULL && opline->opcode == ZEND_FETCH_R && opline->op1_type == IS_CONST) {
            if (strcmp(o1, "_GET") == 0 || strcmp(o1, "_POST") == 0 ||
                strcmp(o1, "_REQUEST") == 0 || strcmp(o1, "_COOKIE") == 0 ||
                strcmp(o1, "_FILES") == 0 || strcmp(o1, "_SERVER") == 0 ||
                strcmp(o1, "_ENV") == 0 || strcmp(o1, "_SESSION") == 0) {
                source_name = o1;
            }
        }
        if (source_name != NULL) {
            char key[PATH_MAX + 32];
            snprintf(key, sizeof(key), "%s:%ld", path_out, line);
            if (!zend_hash_str_exists(&trace_sources, key, strlen(key))) {
                zend_hash_str_add_empty_element(&trace_sources, key, strlen(key));
                fprintf(trace_fp, "%s:%ld | op=%s | pc=%ld | depth=%d | all=1 | source=superglobal:%s",
                        path_out, line, opname, opidx, depth, source_name);
                if (funcname) {
                    fprintf(trace_fp, " | func=%s", funcname);
                }
                if (o1[0]) fprintf(trace_fp, " | o1=%s", o1);
                if (o2[0]) fprintf(trace_fp, " | o2=%s", o2);
                fprintf(trace_fp, "\n");
                trace_lines++;
            }
            return ZEND_USER_OPCODE_DISPATCH;
        }
        if (!tags_match(trace_cfg.tag, o1, strlen(o1)) && !tags_match(trace_cfg.tag, o2, strlen(o2))) {
            return ZEND_USER_OPCODE_DISPATCH;
        }
    }
    if (trace_cfg.all_mode) {
        fprintf(trace_fp, "%s:%ld | op=%s | pc=%ld | depth=%d | all=1",
                path_out, line, opname, opidx, depth);
    } else {
        fprintf(trace_fp, "%s:%ld | op=%s | pc=%ld | depth=%d | target=%d",
                path_out, line, opname, opidx, depth, target_index);
    }
    if (funcname) {
        fprintf(trace_fp, " | func=%s", funcname);
    }
    if (o1[0]) fprintf(trace_fp, " | o1=%s", o1);
    if (o2[0]) fprintf(trace_fp, " | o2=%s", o2);
    if (res[0]) fprintf(trace_fp, " | res=%s", res);
    if (branch_buf[0]) fprintf(trace_fp, " | %s", branch_buf);
    if (target_idx >= 0) fprintf(trace_fp, " | bpc=%ld", target_idx);
    fprintf(trace_fp, "\n");
    trace_lines++;
    return ZEND_USER_OPCODE_DISPATCH;
}


#ifndef PHP_TIA_FLOW_VERSION
#define PHP_TIA_FLOW_VERSION "1.0.0"
#endif

/* One extension, one opcode handler: the flow observer runs first and the
 * file/line tracer second, so a request may carry X-TIA-Flow, X-TIA-Trace or
 * both.  Keeping them in a single module is what stops a later module from
 * overwriting the other module's handlers. */
static int combined_opcode_handler(zend_execute_data *execute_data)
{
    flow_opcode_handler(execute_data);
    opcode_tracer_handler(execute_data);
    return ZEND_USER_OPCODE_DISPATCH;
}

PHP_MINIT_FUNCTION(opcode_tracer)
{
    int i;
    const char *dir = getenv("TRACE_OUTPUT_DIR");
    if (!dir || !*dir) {
        dir = TRACE_DEFAULT_DIR;
    }
    mkdir(dir, 0777);
    for (i = 0; i <= 255; i++) {
        zend_set_user_opcode_handler((zend_uchar) i, combined_opcode_handler);
    }
    zm_startup_tia_flow(type, module_number);
    trace_debug("minit: combined handlers registered");
    return SUCCESS;
}

PHP_RINIT_FUNCTION(opcode_tracer)
{
    trace_fp = NULL;
    trace_lines = 0;
    trace_truncated = 0;
    trace_checked = 0;
    trace_active = 0;
    trace_config_reset(&trace_cfg);
    zend_hash_init(&trace_sources, 16, NULL, NULL, 0);
    if (zm_activate_tia_flow(type, module_number) != SUCCESS) {
        return FAILURE;
    }
    return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(opcode_tracer)
{
    if (trace_fp) {
        fclose(trace_fp);
        trace_fp = NULL;
    }
    zend_hash_destroy(&trace_sources);
    zm_deactivate_tia_flow(type, module_number);
    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(opcode_tracer)
{
    return SUCCESS;
}

PHP_MINFO_FUNCTION(opcode_tracer)
{
    php_info_print_table_start();
    php_info_print_table_header(2, "opcode_tracer support", "enabled");
    php_info_print_table_row(2, "Version", PHP_OPCODE_TRACER_VERSION);
    php_info_print_table_row(2, "Trace header", "X-TIA-Trace");
    php_info_print_table_row(2, "Trace base", TRACE_PROBE_DEFAULT_BASE);
    php_info_print_table_row(2, "Flow header", "X-TIA-Flow");
    php_info_print_table_row(2, "Flow base", "/tmp/tia-flows");
    php_info_print_table_end();
}

const zend_function_entry opcode_tracer_functions[] = {
    PHP_FE_END
};

zend_module_entry opcode_tracer_module_entry = {
    STANDARD_MODULE_HEADER,
    "opcode_tracer",
    opcode_tracer_functions,
    PHP_MINIT(opcode_tracer),
    PHP_MSHUTDOWN(opcode_tracer),
    PHP_RINIT(opcode_tracer),
    PHP_RSHUTDOWN(opcode_tracer),
    PHP_MINFO(opcode_tracer),
    PHP_OPCODE_TRACER_VERSION,
    STANDARD_MODULE_PROPERTIES
};

#ifdef COMPILE_DL_OPCODE_TRACER
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(opcode_tracer)
#endif
