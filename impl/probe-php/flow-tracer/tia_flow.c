/* tia_flow: a separate runtime flow probe.
 *
 * It is deliberately independent from opcode_tracer: its own header
 * (X-TIA-Flow), its own base directory (/tmp/tia-flows), its own file names.
 * It answers one question: where does the request's tag go at runtime?
 *
 * Per request it writes:
 *   - hit=call  : an internal function call whose argument carries the tag
 *   - hit=echo  : an echo/print whose value carries the tag
 *   - hit=ret   : a user function returning a value that carries the tag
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

#include "php_tia_flow.h"

#define FLOW_HEADER "HTTP_X_TIA_FLOW"
#define FLOW_BASE_ENV "TIA_FLOW_BASE"
#define FLOW_BASE_DEFAULT "/tmp/tia-flows"
#define FLOW_ID_LEN 12
#define FLOW_DEFAULT_VALUE 400
#define FLOW_MAX_ARRAY 64

typedef struct {
    char tag[128];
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
static void (*flow_prev_execute_ex)(zend_execute_data *) = NULL;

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
            flow_memcontains(Z_STRVAL_P(entry), Z_STRLEN_P(entry),
                flow_cfg.tag, strlen(flow_cfg.tag))) {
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
        return flow_memcontains(Z_STRVAL_P(zv), Z_STRLEN_P(zv),
            flow_cfg.tag, strlen(flow_cfg.tag));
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
    while (cursor != NULL && depth < 6) {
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
    const char *caller, zval *value, zend_execute_data *frame)
{
    char rendered[2048];
    char stack[4096];
    flow_hits++;
    flow_render(value, rendered, sizeof(rendered));
    flow_stack(frame, stack, sizeof(stack));
    if (flow_fp != NULL) {
        fprintf(flow_fp, "hit=%s func=%s arg=%d caller=%s value=%s stack=%s\n",
            kind, func != NULL ? func : "-", arg, caller, rendered, stack);
    }
}

static int flow_opcode_handler(zend_execute_data *execute_data)
{
    const zend_op *opline;
    zval *operand;
    char caller[PATH_MAX + 32];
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
            flow_note_hit("echo", "-", 0, file, operand, execute_data);
        }
    } else if (opline->opcode == ZEND_RETURN) {
        operand = flow_operand(execute_data, opline, 0);
        if (flow_zval_has_tag(operand)) {
            flow_caller(execute_data, caller, sizeof(caller));
            flow_note_hit("return", ZSTR_VAL(execute_data->func->common.function_name),
                0, caller, operand, execute_data);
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
                flow_note_hit("call", funcname, (int)i + 1, caller, argument, execute_data);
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
            ? ZSTR_VAL(execute_data->func->common.function_name) : "-", 0, "",
            return_value, execute_data);
    }
}


static void flow_execute_ex(zend_execute_data *execute_data)
{
    flow_ensure();
    if (flow_active && flow_fp != NULL && execute_data != NULL &&
        execute_data->func != NULL &&
        execute_data->func->common.function_name != NULL) {
        uint32_t argc = ZEND_CALL_NUM_ARGS(execute_data);
        uint32_t i;
        const char *name = ZSTR_VAL(execute_data->func->common.function_name);
        char caller[PATH_MAX + 32];
        flow_caller(execute_data, caller, sizeof(caller));
        for (i = 0; i < argc; i++) {
            zval *argument = ZEND_CALL_ARG(execute_data, i + 1);
            if (flow_zval_has_tag(argument)) {
                flow_note_hit("arg", name, (int)i + 1, caller, argument, execute_data);
            }
        }
    }
    if (flow_prev_execute_ex != NULL) {
        flow_prev_execute_ex(execute_data);
    } else {
        execute_ex(execute_data);
    }
}

PHP_MINIT_FUNCTION(tia_flow)
{
    int i;
    for (i = 0; i < 256; i++) {
        zend_set_user_opcode_handler(i, flow_opcode_handler);
    }
    flow_prev_internal = zend_execute_internal;
    zend_execute_internal = flow_execute_internal;
    flow_prev_execute_ex = zend_execute_ex;
    zend_execute_ex = flow_execute_ex;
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

zend_module_entry tia_flow_module_entry = {
    STANDARD_MODULE_HEADER,
    "tia_flow",
    NULL,
    PHP_MINIT(tia_flow),
    NULL,
    PHP_RINIT(tia_flow),
    PHP_RSHUTDOWN(tia_flow),
    PHP_MINFO(tia_flow),
    PHP_TIA_FLOW_VERSION,
    STANDARD_MODULE_PROPERTIES
};

#ifdef COMPILE_DL_TIA_FLOW
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(tia_flow)
#endif
