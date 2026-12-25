/* SPDX-License-Identifier: MIT */
/* SPDX-FileCopyrightText: 2026 Fry Networks */
#include "stratum_noid.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static const char *strip_0x(const char *s)
{
    if (s && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return s + 2;
    return s;
}

static int decode_hex(const char *src, uint8_t *dst, size_t nbytes)
{
    src = strip_0x(src);
    if (!src || strlen(src) != nbytes * 2) return -1;
    for (size_t i = 0; i < nbytes; ++i) {
        int hi = hex_val(src[2 * i]);
        int lo = hex_val(src[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        dst[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void encode_hex(const uint8_t *src, size_t nbytes, char *dst)
{
    static const char lut[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; ++i) {
        dst[2 * i]     = lut[(src[i] >> 4) & 0xF];
        dst[2 * i + 1] = lut[src[i] & 0xF];
    }
    dst[2 * nbytes] = '\0';
}

/* RFC 8259 safe JSON string escaper: escapes '"', '\', and control chars < 0x20. */
static int json_escape(const char *src, char *dst, size_t cap)
{
    if (!dst || cap == 0) return -1;
    if (!src) {
        dst[0] = '\0';
        return 0;
    }
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; ++p) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (o + 2 >= cap) return -1;
            dst[o++] = '\\';
            dst[o++] = (char)c;
        } else if (c == '\n') {
            if (o + 2 >= cap) return -1;
            dst[o++] = '\\'; dst[o++] = 'n';
        } else if (c == '\r') {
            if (o + 2 >= cap) return -1;
            dst[o++] = '\\'; dst[o++] = 'r';
        } else if (c == '\t') {
            if (o + 2 >= cap) return -1;
            dst[o++] = '\\'; dst[o++] = 't';
        } else if (c < 0x20) {
            if (o + 6 >= cap) return -1;
            int n = snprintf(dst + o, cap - o, "\\u%04x", (unsigned)c);
            if (n != 6) return -1;
            o += 6;
        } else {
            if (o + 1 >= cap) return -1;
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
    return 0;
}

static uint64_t u64_from_le(const uint8_t b[8])
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | b[i];
    return v;
}

static const char *skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

static const char *read_json_str(const char *p, char *out, size_t cap)
{
    if (!p || !out || cap == 0) return NULL;
    p = skip_ws(p);
    if (*p != '"') return NULL;
    p++;
    size_t i = 0;
    while (*p && *p != '"') {
        char ch;
        if (*p == '\\') {
            if (!p[1]) return NULL;
            p++;
            switch (*p) {
                case 'n':  ch = '\n'; break;
                case 'r':  ch = '\r'; break;
                case 't':  ch = '\t'; break;
                case '"':  ch = '"';  break;
                case '\\': ch = '\\'; break;
                case '/':  ch = '/';  break;
                default:   ch = *p;   break;
            }
        } else {
            ch = *p;
        }
        /* Fail closed on overflow instead of silently truncating job_id / work_domain_id */
        if (i + 1 >= cap) return NULL;
        out[i++] = ch;
        p++;
    }
    if (*p != '"') return NULL;
    out[i] = '\0';
    return p + 1;
}

static const char *skip_json_value(const char *p)
{
    p = skip_ws(p);
    if (*p == '"') {
        p++;
        while (*p && *p != '"') p += (*p == '\\' && p[1]) ? 2 : 1;
        return (*p == '"') ? p + 1 : NULL;
    }
    if (*p == '{' || *p == '[') {
        char open = *p, close = (open == '{') ? '}' : ']';
        int depth = 0;
        while (*p) {
            if (*p == '"') {
                p++;
                while (*p && *p != '"') p += (*p == '\\' && p[1]) ? 2 : 1;
                if (!*p) return NULL;
                p++;
                continue;
            }
            if (*p == open) depth++;
            else if (*p == close) {
                depth--;
                if (depth == 0) return p + 1;
            }
            p++;
        }
        return NULL;
    }
    const char *s = p;
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    return (p > s) ? p : NULL;
}

/* Locate top-level `"key" : <value>` inside a JSON object starting at `{`.
 * Does NOT match occurrences of `"key"` inside string values! */
static const char *find_top_level_key(const char *obj, const char *key)
{
    obj = skip_ws(obj);
    if (*obj != '{') return NULL;
    const char *p = skip_ws(obj + 1);
    size_t klen = strlen(key);
    while (*p && *p != '}') {
        if (*p != '"') return NULL;
        const char *ks = p + 1;
        const char *ke = ks;
        while (*ke && *ke != '"') ke += (*ke == '\\' && ke[1]) ? 2 : 1;
        if (*ke != '"') return NULL;
        int match = ((size_t)(ke - ks) == klen) && (memcmp(ks, key, klen) == 0);
        p = skip_ws(ke + 1);
        if (*p != ':') return NULL;
        p = skip_ws(p + 1);
        if (match) return p;
        p = skip_json_value(p);
        if (!p) return NULL;
        p = skip_ws(p);
        if (*p == ',') {
            p = skip_ws(p + 1);
            continue;
        }
        break;
    }
    return NULL;
}

static int get_json_string(const char *obj, const char *key, char *out, size_t cap)
{
    const char *v = find_top_level_key(obj, key);
    if (!v || *v != '"') return -1;
    return read_json_str(v, out, cap) ? 0 : -1;
}

static int get_json_u64(const char *obj, const char *key, uint64_t *out)
{
    const char *v = find_top_level_key(obj, key);
    if (!v || *v < '0' || *v > '9') return -1;
    *out = strtoull(v, NULL, 10);
    return 0;
}

static int get_json_bool(const char *obj, const char *key, int *out)
{
    const char *v = find_top_level_key(obj, key);
    if (!v) return -1;
    if (strncmp(v, "true", 4) == 0)  { *out = 1; return 0; }
    if (strncmp(v, "false", 5) == 0) { *out = 0; return 0; }
    return -1;
}

int noid_stratum_fmt_subscribe(char *buf, size_t len, uint32_t id, const char *agent)
{
    char esc_agent[192];
    if (json_escape(agent ? agent : "osprey-noid/0.1", esc_agent, sizeof esc_agent) != 0) return -1;
    int n = snprintf(buf, len,
                     "{\"id\":%u,\"method\":\"mining.subscribe\",\"params\":[\"%s\"]}\n",
                     id, esc_agent);
    return (n > 0 && (size_t)n < len) ? n : -1;
}

int noid_stratum_fmt_authorize(char *buf, size_t len, uint32_t id,
                               const char *worker, const char *pass)
{
    char esc_w[256], esc_p[256];
    if (json_escape(worker ? worker : "", esc_w, sizeof esc_w) != 0) return -1;
    if (json_escape(pass ? pass : "x", esc_p, sizeof esc_p) != 0) return -1;
    int n = snprintf(buf, len,
                     "{\"id\":%u,\"method\":\"mining.authorize\",\"params\":[\"%s\",\"%s\"]}\n",
                     id, esc_w, esc_p);
    return (n > 0 && (size_t)n < len) ? n : -1;
}

int noid_stratum_fmt_submit(char *buf, size_t len, uint32_t id,
                            const char *worker, const char *job_id,
                            noid_u128_t nonce)
{
    return noid_stratum_fmt_submit_v1(buf, len, id, worker, job_id, nonce, NULL);
}

int noid_stratum_fmt_submit_v1(char *buf, size_t len, uint32_t id,
                               const char *worker, const char *job_id,
                               noid_u128_t nonce, const char *work_domain_id)
{
    uint8_t nb[16];
    char nonce_hex[33];
    char esc_w[256], esc_j[256], esc_d[192];
    noid_u128_to_le(nonce, nb);
    encode_hex(nb, 16, nonce_hex);

    if (json_escape(job_id ? job_id : "", esc_j, sizeof esc_j) != 0) return -1;

    int n;
    if (work_domain_id && *work_domain_id) {
        if (json_escape(work_domain_id, esc_d, sizeof esc_d) != 0) return -1;
        n = snprintf(buf, len,
                     "{\"id\":%u,\"method\":\"mining.submit\",\"params\":[\"%s\",\"%s\",\"%s\"]}\n",
                     id, esc_j, nonce_hex, esc_d);
    } else {
        if (json_escape(worker ? worker : "", esc_w, sizeof esc_w) != 0) return -1;
        n = snprintf(buf, len,
                     "{\"id\":%u,\"method\":\"mining.submit\",\"params\":[\"%s\",\"%s\",\"%s\"]}\n",
                     id, esc_w, esc_j, nonce_hex);
    }
    return (n > 0 && (size_t)n < len) ? n : -1;
}

int noid_stratum_parse_subscribe_resp(const char *json_line, noid_stratum_sub_t *sub_out)
{
    if (!json_line || !sub_out) return -1;
    memset(sub_out, 0, sizeof *sub_out);
    sub_out->nonce_bits = 64;

    const char *res = find_top_level_key(json_line, "result");
    if (!res || *res != '{') return -1;

    if (get_json_string(res, "protocol", sub_out->protocol, sizeof sub_out->protocol) != 0) {
        return -1;
    }
    uint64_t bits = 64;
    if (get_json_u64(res, "nonce_bits", &bits) == 0) {
        sub_out->nonce_bits = (int)bits;
    }

    char ns_hex[40];
    if (get_json_string(res, "session_namespace", ns_hex, sizeof ns_hex) == 0) {
        uint8_t ns_bytes[8];
        if (decode_hex(ns_hex, ns_bytes, 8) == 0) {
            sub_out->session_nonce_hi64 = u64_from_le(ns_bytes);
            sub_out->has_session_namespace = 1;
        }
    }
    return 0;
}

static int parse_notify_v1_object(const char *obj, noid_stratum_job_t *job_out)
{
    if (get_json_string(obj, "job_id", job_out->job_id, sizeof job_out->job_id) != 0) {
        return -1;
    }

    char fields_hex[528];
    if (get_json_string(obj, "pow_fields_hex", fields_hex, sizeof fields_hex) != 0) {
        return -1;
    }
    uint8_t raw_fields[256];
    if (decode_hex(fields_hex, raw_fields, 256) != 0) return -1;
    for (int i = 0; i < 16; ++i) {
        job_out->fields[i] = noid_u128_from_le(raw_fields + i * 16);
    }

    /* Fail closed if neither share_target_hex nor block_target_hex is valid (NEVER default to 0xFF..FF!) */
    char tgt_hex[80];
    int got_target = 0;
    if (get_json_string(obj, "share_target_hex", tgt_hex, sizeof tgt_hex) == 0 &&
        decode_hex(tgt_hex, job_out->target_le, 32) == 0) {
        got_target = 1;
    } else if (get_json_string(obj, "block_target_hex", tgt_hex, sizeof tgt_hex) == 0 &&
               decode_hex(tgt_hex, job_out->target_le, 32) == 0) {
        got_target = 1;
    }
    if (!got_target) return -1;

    char pref_hex[40];
    if (get_json_string(obj, "nonce_prefix_hex", pref_hex, sizeof pref_hex) == 0) {
        uint8_t pb[8];
        if (decode_hex(pref_hex, pb, 8) == 0) {
            job_out->nonce_hi64 = u64_from_le(pb);
            job_out->has_nonce_prefix = 1;
        }
    }

    (void)get_json_string(obj, "work_domain_id", job_out->work_domain_id,
                          sizeof job_out->work_domain_id);
    (void)get_json_u64(obj, "height", &job_out->height);

    int clean = 0;
    if (get_json_bool(obj, "clean", &clean) == 0 ||
        get_json_bool(obj, "clean_jobs", &clean) == 0) {
        job_out->clean_jobs = clean;
    }
    return 0;
}

static int parse_notify_legacy_array(const char *arr_body, noid_stratum_job_t *job_out)
{
    const char *p = arr_body;
    p = read_json_str(p, job_out->job_id, sizeof job_out->job_id);
    if (!p) return -1;
    p = skip_ws(p);
    if (*p != ',') return -1;
    p++;

    char fields_hex[528];
    p = read_json_str(p, fields_hex, sizeof fields_hex);
    if (!p) return -1;
    uint8_t raw_fields[256];
    if (decode_hex(fields_hex, raw_fields, 256) != 0) return -1;
    for (int i = 0; i < 16; ++i) {
        job_out->fields[i] = noid_u128_from_le(raw_fields + i * 16);
    }

    p = skip_ws(p);
    if (*p != ',') return -1;
    p++;

    char target_hex[80];
    p = read_json_str(p, target_hex, sizeof target_hex);
    if (!p) return -1;
    if (decode_hex(target_hex, job_out->target_le, 32) != 0) return -1;

    p = skip_ws(p);
    if (*p == ',') {
        p = skip_ws(p + 1);
        job_out->clean_jobs = (strncmp(p, "true", 4) == 0) ? 1 : 0;
    }
    return 0;
}

int noid_stratum_parse_notify(const char *json_line, noid_stratum_job_t *job_out)
{
    if (!json_line || !job_out) return -1;
    char method[64];
    if (get_json_string(json_line, "method", method, sizeof method) != 0) return -1;
    if (strcmp(method, "mining.notify") != 0) return -1;

    const char *p = find_top_level_key(json_line, "params");
    if (!p) return -1;
    memset(job_out, 0, sizeof *job_out);

    if (*p == '{') {
        return parse_notify_v1_object(p, job_out);
    }
    if (*p == '[') {
        const char *q = skip_ws(p + 1);
        if (*q == '{') {
            return parse_notify_v1_object(q, job_out);
        }
        return parse_notify_legacy_array(q, job_out);
    }
    return -1;
}

int noid_stratum_parse_reply(const char *json_line, uint32_t *id_out,
                             int *result_bool_out, int *has_error_out)
{
    if (!json_line) return -1;
    /* Check top-level "method" key (NOT substring strstr, which false-positives inside error strings!) */
    if (find_top_level_key(json_line, "method") != NULL) return -1;

    uint64_t id64 = 0;
    if (get_json_u64(json_line, "id", &id64) != 0) return -1;
    if (id_out) *id_out = (uint32_t)id64;

    int has_err = 0;
    const char *ev = find_top_level_key(json_line, "error");
    if (ev && strncmp(ev, "null", 4) != 0) {
        has_err = 1;
    }
    if (has_error_out) *has_error_out = has_err;

    int res_b = 0;
    const char *rv = find_top_level_key(json_line, "result");
    if (rv) {
        if (strncmp(rv, "true", 4) == 0) {
            res_b = 1;
        } else if (strncmp(rv, "false", 5) == 0 || strncmp(rv, "null", 4) == 0) {
            res_b = 0;
        } else if (!has_err) {
            /* Accept truthy non-null result object/string/array when error is null */
            res_b = 1;
        }
    }
    if (result_bool_out) *result_bool_out = res_b;
    return 0;
}

int noid_stratum_is_pause(const char *json_line)
{
    char m[64];
    return (json_line && get_json_string(json_line, "method", m, sizeof m) == 0 &&
            strcmp(m, "mining.pause") == 0) ? 1 : 0;
}

int noid_stratum_is_resume(const char *json_line)
{
    char m[64];
    return (json_line && get_json_string(json_line, "method", m, sizeof m) == 0 &&
            strcmp(m, "mining.resume") == 0) ? 1 : 0;
}

int noid_should_skip_uart_reset(const noid_active_work_t *cur, const noid_active_work_t *cand)
{
    if (!cur || !cand) return 0;
    if (!cur->active || cur->paused || cand->job.clean_jobs) return 0;
    if (memcmp(cur->mid, cand->mid, sizeof cur->mid) != 0) return 0;
    if (memcmp(cur->tail, cand->tail, sizeof cur->tail) != 0) return 0;
    if (cur->nonce_hi64 != cand->nonce_hi64) return 0;
    /* Keep FPGA running uninterrupted only when cand target is identical to or tighter
     * than the hardware-programmed target (so FPGA never drops a valid share for cand). */
    if (memcmp(cand->job.target_le, cur->hw_target_le, 32) == 0 ||
        noid_le256_lt(cand->job.target_le, cur->hw_target_le)) {
        return 1;
    }
    return 0;
}

void noid_apply_clean0_update(noid_active_work_t *cur, const noid_active_work_t *cand)
{
    if (!cur || !cand) return;
    cur->job    = cand->job;
    cur->active = 1;
    cur->paused = 0;
}

noid_cand_eval_t noid_eval_candidate_digest(const noid_active_work_t *work,
                                            const uint8_t sw_dig[32],
                                            const uint8_t hw_dig[32])
{
    if (!work || !sw_dig || !hw_dig) return NOID_CAND_HW_ERROR;
    if (memcmp(sw_dig, hw_dig, 32) != 0) return NOID_CAND_HW_ERROR;
    if (!noid_le256_lt(sw_dig, work->hw_target_le)) return NOID_CAND_HW_ERROR;
    if (!noid_le256_lt(sw_dig, work->job.target_le)) return NOID_CAND_FILTERED;
    return NOID_CAND_SUBMIT;
}
