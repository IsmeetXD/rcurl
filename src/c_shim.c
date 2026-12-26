#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int rcurl_easy_setopt_long(void *curl, int option, long val);
extern int rcurl_easy_setopt_ptr(void *curl, int option, const void *val);
extern int rcurl_easy_setopt_offt(void *curl, int option, int64_t val);
extern int rcurl_easy_getinfo_ptr(void *curl, int info, void *out);

extern int rcurl_multi_setopt_long(void *multi, int option, long val);
extern int rcurl_multi_setopt_ptr(void *multi, int option, const void *val);
extern int rcurl_multi_setopt_offt(void *multi, int option, int64_t val);

extern int rcurl_share_setopt_long(void *share, int option, long val);
extern int rcurl_share_setopt_ptr(void *share, int option, const void *val);

int curl_easy_setopt(void *curl, int option, ...) {
    va_list ap;
    va_start(ap, option);
    int rc;
    if (option >= 30000 && option < 40000) {
        int64_t v = va_arg(ap, long long);
        rc = rcurl_easy_setopt_offt(curl, option, v);
    } else if (option >= 10000) {
        const void *p = va_arg(ap, const void *);
        rc = rcurl_easy_setopt_ptr(curl, option, p);
    } else {
        long v = va_arg(ap, long);
        rc = rcurl_easy_setopt_long(curl, option, v);
    }
    va_end(ap);
    return rc;
}

int curl_easy_getinfo(void *curl, int info, ...) {
    va_list ap;
    va_start(ap, info);
    void *out = va_arg(ap, void *);
    va_end(ap);
    return rcurl_easy_getinfo_ptr(curl, info, out);
}

int curl_multi_setopt(void *multi, int option, ...) {
    va_list ap;
    va_start(ap, option);
    int rc;
    if (option >= 30000 && option < 40000) {
        int64_t v = va_arg(ap, long long);
        rc = rcurl_multi_setopt_offt(multi, option, v);
    } else if (option >= 10000) {
        const void *p = va_arg(ap, const void *);
        rc = rcurl_multi_setopt_ptr(multi, option, p);
    } else {
        long v = va_arg(ap, long);
        rc = rcurl_multi_setopt_long(multi, option, v);
    }
    va_end(ap);
    return rc;
}

int curl_share_setopt(void *share, int option, ...) {
    va_list ap;
    va_start(ap, option);
    int rc;
    if (option == 3 || option == 4 || option == 5) {
        const void *p = va_arg(ap, const void *);
        rc = rcurl_share_setopt_ptr(share, option, p);
    } else {
        long v = va_arg(ap, long);
        rc = rcurl_share_setopt_long(share, option, v);
    }
    va_end(ap);
    return rc;
}

struct rcurl_httppost {
    struct rcurl_httppost *next;
    char *name;
    long namelength;
    char *contents;
    long contentslength;
    char *buffer;
    long bufferlength;
    char *contenttype;
    void *contentheader;
    struct rcurl_httppost *more;
    long flags;
    char *showfilename;
    void *userp;
    int64_t contentlen;
};

struct rcurl_forms {
    int option;
    const char *value;
};

void rcurl_fwrite_stderr(void *fp, const char *buf, size_t len) {
    if (fp && buf && len) {
        fwrite(buf, 1, len, (FILE *)fp);
        fflush((FILE *)fp);
    }
}

static char *rcurl_strdup_len(const char *s, size_t len) {
    if (!s) return NULL;
    char *out = (char *)malloc(len + 1);
    if (!out) return NULL;
    if (len) memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

static char *rcurl_strdup0(const char *s) {
    return s ? rcurl_strdup_len(s, strlen(s)) : NULL;
}

void curl_formfree(void *form) {
    struct rcurl_httppost *cur = (struct rcurl_httppost *)form;
    while (cur) {
        struct rcurl_httppost *next = cur->next;
        if (cur->more) curl_formfree(cur->more);
        if (cur->name && !(cur->flags & (1L << 2))) free(cur->name);
        if (cur->contents && !(cur->flags & (1L << 3))) free(cur->contents);
        if (cur->buffer && !(cur->flags & (1L << 5))) free(cur->buffer);
        if (cur->contenttype) free(cur->contenttype);
        if (cur->showfilename) free(cur->showfilename);
        free(cur);
        cur = next;
    }
}

int curl_formadd(void **httppost, void **last_post, ...) {
    if (!httppost || !last_post) return 4; /* CURL_FORMADD_NULL */
    const char *name = NULL;
    long namelength = 0;
    int copy_name = 1;
    const char *contents = NULL;
    int64_t contentslength = -1;
    int copy_contents = 1;
    const char *file_path = NULL;
    const char *filename = NULL;
    const char *contenttype = NULL;
    const char *buf_name = NULL;
    const char *buf_ptr = NULL;
    long buf_len = 0;
    void *contentheader = NULL;
    long flags = 0;

    va_list ap;
    va_start(ap, last_post);
    const struct rcurl_forms *arr = NULL;
    int arr_idx = 0;
    for (;;) {
        int opt;
        if (arr) {
            opt = arr[arr_idx].option;
            if (opt == 17 /* CURLFORM_END */) {
                arr = NULL;
                continue;
            }
        } else {
            opt = va_arg(ap, int);
        }
        if (opt == 17 /* CURLFORM_END */) break;
        const void *ptr_arg = NULL;
        long long_arg = 0;
        int64_t offt_arg = 0;
        if (opt == 3 || opt == 6 || opt == 13) {
            long_arg = arr ? (long)(intptr_t)arr[arr_idx].value : va_arg(ap, long);
        } else if (opt == 20) {
            offt_arg = arr ? (int64_t)(intptr_t)arr[arr_idx].value : va_arg(ap, int64_t);
        } else {
            ptr_arg = arr ? (const void *)arr[arr_idx].value : va_arg(ap, const void *);
        }
        if (arr) arr_idx++;

        switch (opt) {
        case 1: /* COPYNAME */
            name = (const char *)ptr_arg;
            copy_name = 1;
            break;
        case 2: /* PTRNAME */
            name = (const char *)ptr_arg;
            copy_name = 0;
            flags |= (1L << 2);
            break;
        case 3: /* NAMELENGTH */
            namelength = long_arg;
            break;
        case 4: /* COPYCONTENTS */
            contents = (const char *)ptr_arg;
            copy_contents = 1;
            break;
        case 5: /* PTRCONTENTS */
            contents = (const char *)ptr_arg;
            copy_contents = 0;
            flags |= (1L << 3);
            break;
        case 6: /* CONTENTSLENGTH */
            contentslength = (int64_t)long_arg;
            flags |= (1L << 8);
            break;
        case 20: /* CONTENTLEN */
            contentslength = offt_arg;
            flags |= (1L << 7);
            break;
        case 8: /* ARRAY */
            if (arr) { va_end(ap); return 6; } /* ILLEGAL_ARRAY */
            arr = (const struct rcurl_forms *)ptr_arg;
            arr_idx = 0;
            break;
        case 10: /* FILE */
            file_path = (const char *)ptr_arg;
            flags |= (1L << 0);
            break;
        case 7: /* FILECONTENT */
            file_path = (const char *)ptr_arg;
            flags |= (1L << 1);
            break;
        case 11: /* BUFFER */
            buf_name = (const char *)ptr_arg;
            flags |= (1L << 4);
            break;
        case 12: /* BUFFERPTR */
            buf_ptr = (const char *)ptr_arg;
            flags |= (1L << 5);
            break;
        case 13: /* BUFFERLENGTH */
            buf_len = long_arg;
            break;
        case 14: /* CONTENTTYPE */
            contenttype = (const char *)ptr_arg;
            break;
        case 15: /* CONTENTHEADER */
            contentheader = (void *)ptr_arg;
            break;
        case 16: /* FILENAME */
            filename = (const char *)ptr_arg;
            break;
        default:
            break;
        }
    }
    va_end(ap);

    if (!name) return 5; /* INCOMPLETE */
    struct rcurl_httppost *node = (struct rcurl_httppost *)calloc(1, sizeof(struct rcurl_httppost));
    if (!node) return 1; /* MEMORY */
    size_t nlen = (namelength > 0) ? (size_t)namelength : strlen(name);
    node->name = copy_name ? rcurl_strdup_len(name, nlen) : (char *)name;
    node->namelength = (long)nlen;
    node->flags = flags;
    node->contenttype = rcurl_strdup0(contenttype);
    node->contentheader = contentheader;

    if (file_path) {
        node->contents = rcurl_strdup0(file_path);
        node->flags &= ~(1L << 3);
        node->showfilename = rcurl_strdup0(filename);
    } else if (buf_ptr) {
        node->buffer = (char *)buf_ptr;
        node->bufferlength = buf_len;
        node->contents = rcurl_strdup_len(buf_ptr, buf_len > 0 ? (size_t)buf_len : 0);
        node->contentslength = buf_len;
        node->flags &= ~(1L << 3);
        node->showfilename = rcurl_strdup0(filename ? filename : buf_name);
    } else if (contents) {
        size_t clen = (contentslength >= 0) ? (size_t)contentslength : strlen(contents);
        node->contents = copy_contents ? rcurl_strdup_len(contents, clen) : (char *)contents;
        node->contentslength = (long)clen;
        node->contentlen = (int64_t)clen;
    }

    struct rcurl_httppost **head = (struct rcurl_httppost **)httppost;
    struct rcurl_httppost **tail = (struct rcurl_httppost **)last_post;
    if (!*head) {
        *head = node;
    } else if (*tail) {
        (*tail)->next = node;
    } else {
        struct rcurl_httppost *p = *head;
        while (p->next) p = p->next;
        p->next = node;
    }
    *tail = node;
    return 0;
}

int curl_mvprintf(const char *format, va_list ap) {
    return vprintf(format, ap);
}

int curl_mprintf(const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vprintf(format, ap);
    va_end(ap);
    return r;
}

int curl_mvfprintf(FILE *fd, const char *format, va_list ap) {
    return vfprintf(fd, format, ap);
}

int curl_mfprintf(FILE *fd, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vfprintf(fd, format, ap);
    va_end(ap);
    return r;
}

int curl_mvsprintf(char *buffer, const char *format, va_list ap) {
    return vsprintf(buffer, format, ap);
}

int curl_msprintf(char *buffer, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vsprintf(buffer, format, ap);
    va_end(ap);
    return r;
}

int curl_mvsnprintf(char *buffer, size_t maxlength, const char *format, va_list ap) {
    return vsnprintf(buffer, maxlength, format, ap);
}

int curl_msnprintf(char *buffer, size_t maxlength, const char *format, ...) {
    va_list ap;
    va_start(ap, maxlength);
    int r = vsnprintf(buffer, maxlength, format, ap);
    va_end(ap);
    return r;
}

char *curl_mvaprintf(const char *format, va_list ap) {
    va_list copy;
    va_copy(copy, ap);
    int n = vsnprintf(NULL, 0, format, copy);
    va_end(copy);
    if (n < 0) return NULL;
    char *buf = (char *)malloc((size_t)n + 1);
    if (!buf) return NULL;
    vsnprintf(buf, (size_t)n + 1, format, ap);
    return buf;
}

char *curl_maprintf(const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    char *res = curl_mvaprintf(format, ap);
    va_end(ap);
    return res;
}
