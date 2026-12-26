
/*
 * Copyright (C) 2025 Web Server LLC
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#ifndef _NGX_SLAB_H_INCLUDED_
#define _NGX_SLAB_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>


typedef struct ngx_slab_page_s  ngx_slab_page_t;

struct ngx_slab_page_s {
    uintptr_t         slab;
    ngx_slab_page_t  *next;
    uintptr_t         prev;
};


typedef struct {
    ngx_uint_t        total;
    ngx_uint_t        used;

    ngx_uint_t        reqs;
    ngx_uint_t        fails;
} ngx_slab_stat_t;


typedef struct {
    ngx_shmtx_sh_t    lock;

    size_t            min_size;
    size_t            min_shift;

    ngx_slab_page_t  *pages;
    ngx_slab_page_t  *last;
    ngx_slab_page_t   free;

    ngx_slab_stat_t  *stats;
    ngx_uint_t        pfree;

    u_char           *start;
    u_char           *end;

    ngx_shmtx_t       mutex;

    u_char           *log_ctx;
    u_char            zero;

    unsigned          log_nomem:1;

    void             *data;
    void             *addr;
} ngx_slab_pool_t;


#if (NGX_EXT)

typedef struct {
    void             *addr;
    size_t            size;
    off_t             offset;
    ngx_str_t         signature;
    uint64_t          writer;
} ngx_slab_state_header_t;


typedef struct {
    uintptr_t         base;
    ngx_str_t         image;
} ngx_slab_snapshot_t;


/* Disk records can be unaligned.  Copy structures before reading fields. */
static ngx_inline u_char *
ngx_slab_snapshot_at(ngx_slab_snapshot_t *snap, uintptr_t addr, size_t size)
{
    uintptr_t  off;

    off = addr - snap->base;

    if (addr < snap->base
        || off > snap->image.len
        || size > snap->image.len - off)
    {
        return NULL;
    }

    return snap->image.data + off;
}


#endif


void ngx_slab_sizes_init(void);
void ngx_slab_init(ngx_slab_pool_t *pool);
void *ngx_slab_alloc(ngx_slab_pool_t *pool, size_t size);
void *ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size);
void *ngx_slab_calloc(ngx_slab_pool_t *pool, size_t size);
void *ngx_slab_calloc_locked(ngx_slab_pool_t *pool, size_t size);
void ngx_slab_free(ngx_slab_pool_t *pool, void *p);
void ngx_slab_free_locked(ngx_slab_pool_t *pool, void *p);


#if (NGX_EXT)
ngx_int_t ngx_slab_save_pool(ngx_slab_state_header_t *hdr, ngx_file_t *file);
ngx_int_t ngx_slab_read_header(ngx_slab_state_header_t *hdr, ngx_file_t *file);
ngx_int_t ngx_slab_read_pool(ngx_slab_state_header_t *hdr, ngx_file_t *file,
    ngx_slab_pool_t *pool, ngx_slab_pool_t *saved);
ngx_int_t ngx_slab_restore_pool(ngx_slab_state_header_t *hdr, ngx_file_t *file);
#endif


#endif /* _NGX_SLAB_H_INCLUDED_ */
