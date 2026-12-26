
/*
 * Copyright (C) 2025 Web Server LLC
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#ifndef _NGX_HTTP_CACHE_H_INCLUDED_
#define _NGX_HTTP_CACHE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


#define NGX_HTTP_CACHE_MISS          1
#define NGX_HTTP_CACHE_BYPASS        2
#define NGX_HTTP_CACHE_EXPIRED       3
#define NGX_HTTP_CACHE_STALE         4
#define NGX_HTTP_CACHE_UPDATING      5
#define NGX_HTTP_CACHE_REVALIDATED   6
#define NGX_HTTP_CACHE_HIT           7
#define NGX_HTTP_CACHE_SCARCE        8

#define NGX_HTTP_CACHE_KEY_LEN       16
#define NGX_HTTP_CACHE_ETAG_LEN      128
#define NGX_HTTP_CACHE_VARY_LEN      128

#define NGX_HTTP_CACHE_VERSION       5

#if (NGX_EXT)
#define NGX_HTTP_CACHE_SH_SIGNATURE                                           \
    "http-proxy-cache:1:"                                                    \
    ngx_value(NGX_PTR_SIZE) ":"                                               \
    ngx_value(NGX_SIG_ATOMIC_T_SIZE) ":"                                      \
    ngx_value(NGX_TIME_T_SIZE) ":"                                            \
    ngx_value(NGX_HTTP_CACHE_KEY_LEN)

/*
 * Cache header version 5 has no dedicated flags field for response
 * Cache-Control metadata.  valid_msec is stored as u_short on disk, but the
 * actual millisecond value is always 0..999.  Reuse the high bit to persist
 * "must-revalidate/proxy-revalidate" without changing the cache file layout
 * or bumping NGX_HTTP_CACHE_VERSION.  Any code that reads valid_msec from
 * disk must mask this bit out before using it as a time value.
 */
#define NGX_HTTP_CACHE_MUST_REVALIDATE  0x8000
#endif


typedef struct {
    ngx_uint_t                       status;
#if (NGX_EXT)
    ngx_http_complex_value_t        *valid;
#else
    time_t                           valid;
#endif
} ngx_http_cache_valid_t;


typedef struct {
    ngx_rbtree_node_t                node;
    ngx_queue_t                      queue;

    u_char                           key[NGX_HTTP_CACHE_KEY_LEN
                                         - sizeof(ngx_rbtree_key_t)];

    unsigned                         count:20;
    unsigned                         uses:10;
    unsigned                         valid_msec:10;
    unsigned                         error:10;
    unsigned                         exists:1;
    unsigned                         updating:1;
    unsigned                         deleting:1;
    unsigned                         purged:1;
#if (NGX_EXT)
    unsigned                         lock_expired:1;
                                     /* 9 unused bits */
#else
                                     /* 10 unused bits */
#endif

    ngx_file_uniq_t                  uniq;
    time_t                           expire;
    time_t                           valid_sec;
    size_t                           body_start;
    off_t                            fs_size;
    ngx_msec_t                       lock_time;
#if (NGX_EXT)
    ngx_pid_t                        lock_commit_pid;
    uint32_t                         lock_generation;
#endif
} ngx_http_file_cache_node_t;


#if (NGX_EXT && !(NGX_WIN32))
typedef struct ngx_http_cache_early_s  ngx_http_cache_early_t;
#endif


struct ngx_http_cache_s {
    ngx_file_t                       file;
    ngx_array_t                      keys;
    uint32_t                         crc32;
    u_char                           key[NGX_HTTP_CACHE_KEY_LEN];
    u_char                           main[NGX_HTTP_CACHE_KEY_LEN];

    ngx_file_uniq_t                  uniq;
    time_t                           valid_sec;
    time_t                           updating_sec;
    time_t                           error_sec;
    time_t                           last_modified;
    time_t                           date;

    ngx_str_t                        etag;
    ngx_str_t                        vary;
    u_char                           variant[NGX_HTTP_CACHE_KEY_LEN];

    size_t                           buffer_size;
    size_t                           header_start;
    size_t                           body_start;
    off_t                            length;
    off_t                            fs_size;

    ngx_uint_t                       min_uses;
    ngx_uint_t                       error;
    ngx_uint_t                       valid_msec;
    ngx_uint_t                       vary_tag;

    ngx_buf_t                       *buf;

    ngx_http_file_cache_t           *file_cache;
    ngx_http_file_cache_node_t      *node;

#if (NGX_THREADS || NGX_COMPAT)
    ngx_thread_task_t               *thread_task;
#endif

    ngx_msec_t                       lock_timeout;
    ngx_msec_t                       lock_age;
#if (NGX_EXT)
    ngx_msec_t                       lock_poll_interval;
    uint32_t                         lock_generation;
#endif
    ngx_msec_t                       lock_time;
    ngx_msec_t                       wait_time;

#if (NGX_EXT)
#if !(NGX_WIN32)
    ngx_http_cache_early_t          *early;
    ngx_atomic_uint_t                early_epoch;
    u_char                           early_id[NGX_HTTP_CACHE_KEY_LEN];
    unsigned                         early_watch:1;
    unsigned                         early_read:1;
    unsigned                         early_reader:1;
#endif

    ngx_pool_t                      *lock_expired_pool;
    size_t                           lock_expired_buffer_size;

    unsigned                         lock_expired:1;
    unsigned                         lock_expired_owner:1;
    unsigned                         lock_expired_wait:1;
    unsigned                         lock_expired_uncached:1;
    unsigned                         lock_expired_bypass:1;
    unsigned                         lock_expired_watch:1;
    unsigned                         lock_expired_committed:1;
    unsigned                         lock_expired_pool_cleanup:1;
    unsigned                         lock_expired_commit:1;
#endif

    ngx_event_t                      wait_event;

    unsigned                         lock:1;
    unsigned                         waiting:1;

    unsigned                         updated:1;
    unsigned                         updating:1;
    unsigned                         exists:1;
    unsigned                         temp_file:1;
    unsigned                         purged:1;
    unsigned                         reading:1;
    unsigned                         secondary:1;
    unsigned                         update_variant:1;
    unsigned                         background:1;

    unsigned                         stale_updating:1;
    unsigned                         stale_error:1;
#if (NGX_EXT)
    unsigned                         stale_must_revalidate:1;
    unsigned                         must_revalidate:1;
#endif
};


typedef struct {
    ngx_uint_t                       version;
    time_t                           valid_sec;
    time_t                           updating_sec;
    time_t                           error_sec;
    time_t                           last_modified;
    time_t                           date;
    uint32_t                         crc32;
    u_short                          valid_msec;
    u_short                          header_start;
    u_short                          body_start;
    u_char                           etag_len;
    u_char                           etag[NGX_HTTP_CACHE_ETAG_LEN];
    u_char                           vary_len;
    u_char                           vary[NGX_HTTP_CACHE_VARY_LEN];
    u_char                           variant[NGX_HTTP_CACHE_KEY_LEN];
} ngx_http_file_cache_header_t;


typedef struct {
    ngx_rbtree_t                     rbtree;
    ngx_rbtree_node_t                sentinel;
    ngx_queue_t                      queue;
    ngx_atomic_t                     cold;
    ngx_atomic_t                     loading;
    off_t                            size;
    ngx_uint_t                       count;
    ngx_uint_t                       watermark;
} ngx_http_file_cache_sh_t;


struct ngx_http_file_cache_s {
    ngx_http_file_cache_sh_t        *sh;
    ngx_slab_pool_t                 *shpool;

    ngx_path_t                      *path;

    off_t                            min_free;
    off_t                            max_size;
    size_t                           bsize;

    time_t                           inactive;

    time_t                           fail_time;

    ngx_uint_t                       files;
    ngx_uint_t                       loader_files;
    ngx_msec_t                       last;
    ngx_msec_t                       loader_sleep;
    ngx_msec_t                       loader_threshold;

    ngx_uint_t                       manager_files;
    ngx_msec_t                       manager_sleep;
    ngx_msec_t                       manager_threshold;

    ngx_shm_zone_t                  *shm_zone;

    ngx_uint_t                       use_temp_path;
                                     /* unsigned use_temp_path:1 */
};


ngx_int_t ngx_http_file_cache_new(ngx_http_request_t *r);
ngx_int_t ngx_http_file_cache_create(ngx_http_request_t *r);
void ngx_http_file_cache_create_key(ngx_http_request_t *r);
ngx_int_t ngx_http_file_cache_open(ngx_http_request_t *r);
#if (NGX_EXT)
ngx_int_t ngx_http_file_cache_lock_expired(ngx_http_request_t *r);
ngx_int_t ngx_http_file_cache_lock_expired_valid(ngx_http_request_t *r);
#endif
ngx_int_t ngx_http_file_cache_set_header(ngx_http_request_t *r, u_char *buf);
void ngx_http_file_cache_update(ngx_http_request_t *r, ngx_temp_file_t *tf);
void ngx_http_file_cache_update_header(ngx_http_request_t *r);
ngx_int_t ngx_http_cache_send(ngx_http_request_t *);
void ngx_http_file_cache_free(ngx_http_cache_t *c, ngx_temp_file_t *tf);
#if (NGX_EXT)
time_t ngx_http_file_cache_valid(ngx_http_request_t *r,
    ngx_array_t *cache_valid, ngx_uint_t status);
#else
time_t ngx_http_file_cache_valid(ngx_array_t *cache_valid, ngx_uint_t status);
#endif

char *ngx_http_file_cache_set_slot(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
char *ngx_http_file_cache_valid_set_slot(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);


#if (NGX_EXT && !(NGX_WIN32))
ngx_int_t ngx_http_cache_early_configure(ngx_conf_t *cf,
    ngx_shm_zone_t **zone);
void ngx_http_cache_early_progress(ngx_http_request_t *r, ngx_temp_file_t *tf);
void ngx_http_cache_early_invalidate(ngx_shm_zone_t *zone, const u_char *id);
ngx_uint_t ngx_http_cache_early_ready(ngx_http_request_t *r);
#endif


extern ngx_str_t  ngx_http_cache_status[];


#endif /* _NGX_HTTP_CACHE_H_INCLUDED_ */
