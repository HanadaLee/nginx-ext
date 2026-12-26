
/*
 * Copyright (C) 2025 Web Server LLC
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */

#include <ngx_config.h>
#include <ngx_core.h>


#define NGX_SLAB_PAGE_MASK   3
#define NGX_SLAB_PAGE        0
#define NGX_SLAB_BIG         1
#define NGX_SLAB_EXACT       2
#define NGX_SLAB_SMALL       3

#if (NGX_PTR_SIZE == 4)

#define NGX_SLAB_PAGE_FREE   0
#define NGX_SLAB_PAGE_BUSY   0xffffffff
#define NGX_SLAB_PAGE_START  0x80000000

#define NGX_SLAB_SHIFT_MASK  0x0000000f
#define NGX_SLAB_MAP_MASK    0xffff0000
#define NGX_SLAB_MAP_SHIFT   16

#define NGX_SLAB_BUSY        0xffffffff

#else /* (NGX_PTR_SIZE == 8) */

#define NGX_SLAB_PAGE_FREE   0
#define NGX_SLAB_PAGE_BUSY   0xffffffffffffffff
#define NGX_SLAB_PAGE_START  0x8000000000000000

#define NGX_SLAB_SHIFT_MASK  0x000000000000000f
#define NGX_SLAB_MAP_MASK    0xffffffff00000000
#define NGX_SLAB_MAP_SHIFT   32

#define NGX_SLAB_BUSY        0xffffffffffffffff

#endif


#define ngx_slab_slots(pool)                                                  \
    (ngx_slab_page_t *) ((u_char *) (pool) + sizeof(ngx_slab_pool_t))

#define ngx_slab_page_type(page)   ((page)->prev & NGX_SLAB_PAGE_MASK)

#define ngx_slab_page_prev(page)                                              \
    (ngx_slab_page_t *) ((page)->prev & ~NGX_SLAB_PAGE_MASK)

#define ngx_slab_page_addr(pool, page)                                        \
    ((((page) - (pool)->pages) << ngx_pagesize_shift)                         \
     + (uintptr_t) (pool)->start)


#if (NGX_DEBUG_MALLOC)

#define ngx_slab_junk(p, size)     ngx_memset(p, 0xA5, size)

#elif (NGX_HAVE_DEBUG_MALLOC)

#define ngx_slab_junk(p, size)                                                \
    if (ngx_debug_malloc)          ngx_memset(p, 0xA5, size)

#else

#define ngx_slab_junk(p, size)

#endif

#if (NGX_EXT)

#define NGX_SLAB_SIGN                                                        \
    ngx_value(NGX_PTR_SIZE) ":"                                               \
    ngx_value(NGX_SIG_ATOMIC_T_SIZE) ":"                                      \
    NGX_MODULE_SIGNATURE_20 ":" NGX_MODULE_SIGNATURE_21

#define NGX_SLAB_MAGICK_TXT  "nginx-shm-001:" NGX_SLAB_SIGN
#define NGX_SLAB_MAGICK      ((u_char *) NGX_SLAB_MAGICK_TXT)
#define NGX_SLAB_MAGICK_LEN  (sizeof(NGX_SLAB_MAGICK_TXT) - 1)
#define NGX_SLAB_HEADER_LEN  (NGX_SLAB_MAGICK_LEN + NGX_INT64_LEN * 4 + 5)

#define ngx_slab_addr_to_u64(ptr)     ((uint64_t) (uintptr_t) ptr)
#define ngx_slab_u64_to_addr(val)     ((void *) (uintptr_t) val)


static ngx_int_t ngx_slab_write_header(ngx_slab_state_header_t *hdr,
    ngx_file_t *file);
static ngx_inline ngx_int_t ngx_slab_header_next_token(ngx_str_t *token,
    u_char **p, u_char *end);
static ngx_inline ngx_int_t ngx_slab_header_next_hexnum(uint64_t *res,
    u_char **p, u_char *end, ngx_log_t *log);
static ngx_int_t ngx_slab_save_pages(ngx_slab_pool_t *pool, off_t header_off,
    ngx_file_t *file);
static ngx_int_t ngx_slab_check_pages(ngx_slab_pool_t *pool,
    ngx_slab_pool_t *saved);
static ngx_int_t ngx_slab_check_chunks(ngx_slab_pool_t *pool,
    ngx_slab_page_t *page);
static size_t ngx_slab_object_size(ngx_slab_pool_t *pool, void *ptr);
static ngx_int_t ngx_slab_check_list(ngx_slab_pool_t *pool,
    ngx_slab_page_t *head, ngx_slab_page_t *page, ngx_uint_t shift,
    ngx_uint_t *left);
static ngx_int_t ngx_slab_read_pages(ngx_slab_pool_t *pool, ngx_file_t *file,
    off_t meta_offset);

#endif


static ngx_slab_page_t *ngx_slab_alloc_pages(ngx_slab_pool_t *pool,
    ngx_uint_t pages);
static void ngx_slab_free_pages(ngx_slab_pool_t *pool, ngx_slab_page_t *page,
    ngx_uint_t pages);
static void ngx_slab_error(ngx_slab_pool_t *pool, ngx_uint_t level,
    char *text);


static ngx_uint_t  ngx_slab_max_size;
static ngx_uint_t  ngx_slab_exact_size;
static ngx_uint_t  ngx_slab_exact_shift;


void
ngx_slab_sizes_init(void)
{
    ngx_uint_t  n;

    ngx_slab_max_size = ngx_pagesize / 2;
    ngx_slab_exact_size = ngx_pagesize / (8 * sizeof(uintptr_t));
    for (n = ngx_slab_exact_size; n >>= 1; ngx_slab_exact_shift++) {
        /* void */
    }
}


void
ngx_slab_init(ngx_slab_pool_t *pool)
{
    u_char           *p;
    size_t            size;
    ngx_int_t         m;
    ngx_uint_t        i, n, pages;
    ngx_slab_page_t  *slots, *page;

    pool->min_size = (size_t) 1 << pool->min_shift;

    slots = ngx_slab_slots(pool);

    p = (u_char *) slots;
    size = pool->end - p;

    ngx_slab_junk(p, size);

    n = ngx_pagesize_shift - pool->min_shift;

    for (i = 0; i < n; i++) {
        /* only "next" is used in list head */
        slots[i].slab = 0;
        slots[i].next = &slots[i];
        slots[i].prev = 0;
    }

    p += n * sizeof(ngx_slab_page_t);

    pool->stats = (ngx_slab_stat_t *) p;
    ngx_memzero(pool->stats, n * sizeof(ngx_slab_stat_t));

    p += n * sizeof(ngx_slab_stat_t);

    size -= n * (sizeof(ngx_slab_page_t) + sizeof(ngx_slab_stat_t));

    pages = (ngx_uint_t) (size / (ngx_pagesize + sizeof(ngx_slab_page_t)));

    pool->pages = (ngx_slab_page_t *) p;
    ngx_memzero(pool->pages, pages * sizeof(ngx_slab_page_t));

    page = pool->pages;

    /* only "next" is used in list head */
    pool->free.slab = 0;
    pool->free.next = page;
    pool->free.prev = 0;

    page->slab = pages;
    page->next = &pool->free;
    page->prev = (uintptr_t) &pool->free;

    pool->start = ngx_align_ptr(p + pages * sizeof(ngx_slab_page_t),
                                ngx_pagesize);

    m = pages - (pool->end - pool->start) / ngx_pagesize;
    if (m > 0) {
        pages -= m;
        page->slab = pages;
    }

    pool->last = pool->pages + pages;
    pool->pfree = pages;

    pool->log_nomem = 1;
    pool->log_ctx = &pool->zero;
    pool->zero = '\0';
}


void *
ngx_slab_alloc(ngx_slab_pool_t *pool, size_t size)
{
    void  *p;

    ngx_shmtx_lock(&pool->mutex);

    p = ngx_slab_alloc_locked(pool, size);

    ngx_shmtx_unlock(&pool->mutex);

    return p;
}


void *
ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size)
{
    size_t            s;
    uintptr_t         p, m, mask, *bitmap;
    ngx_uint_t        i, n, slot, shift, map;
    ngx_slab_page_t  *page, *prev, *slots;

    if (size > ngx_slab_max_size) {

        ngx_log_debug1(NGX_LOG_DEBUG_ALLOC, ngx_cycle->log, 0,
                       "slab alloc: %uz", size);

        page = ngx_slab_alloc_pages(pool, (size >> ngx_pagesize_shift)
                                          + ((size % ngx_pagesize) ? 1 : 0));
        if (page) {
            p = ngx_slab_page_addr(pool, page);

        } else {
            p = 0;
        }

        goto done;
    }

    if (size > pool->min_size) {
        shift = 1;
        for (s = size - 1; s >>= 1; shift++) { /* void */ }
        slot = shift - pool->min_shift;

    } else {
        shift = pool->min_shift;
        slot = 0;
    }

    pool->stats[slot].reqs++;

    ngx_log_debug2(NGX_LOG_DEBUG_ALLOC, ngx_cycle->log, 0,
                   "slab alloc: %uz slot: %ui", size, slot);

    slots = ngx_slab_slots(pool);
    page = slots[slot].next;

    if (page->next != page) {

        if (shift < ngx_slab_exact_shift) {

            bitmap = (uintptr_t *) ngx_slab_page_addr(pool, page);

            map = (ngx_pagesize >> shift) / (8 * sizeof(uintptr_t));

            for (n = 0; n < map; n++) {

                if (bitmap[n] != NGX_SLAB_BUSY) {

                    for (m = 1, i = 0; m; m <<= 1, i++) {
                        if (bitmap[n] & m) {
                            continue;
                        }

                        bitmap[n] |= m;

                        i = (n * 8 * sizeof(uintptr_t) + i) << shift;

                        p = (uintptr_t) bitmap + i;

                        pool->stats[slot].used++;

                        if (bitmap[n] == NGX_SLAB_BUSY) {
                            for (n = n + 1; n < map; n++) {
                                if (bitmap[n] != NGX_SLAB_BUSY) {
                                    goto done;
                                }
                            }

                            prev = ngx_slab_page_prev(page);
                            prev->next = page->next;
                            page->next->prev = page->prev;

                            page->next = NULL;
                            page->prev = NGX_SLAB_SMALL;
                        }

                        goto done;
                    }
                }
            }

        } else if (shift == ngx_slab_exact_shift) {

            for (m = 1, i = 0; m; m <<= 1, i++) {
                if (page->slab & m) {
                    continue;
                }

                page->slab |= m;

                if (page->slab == NGX_SLAB_BUSY) {
                    prev = ngx_slab_page_prev(page);
                    prev->next = page->next;
                    page->next->prev = page->prev;

                    page->next = NULL;
                    page->prev = NGX_SLAB_EXACT;
                }

                p = ngx_slab_page_addr(pool, page) + (i << shift);

                pool->stats[slot].used++;

                goto done;
            }

        } else { /* shift > ngx_slab_exact_shift */

            mask = ((uintptr_t) 1 << (ngx_pagesize >> shift)) - 1;
            mask <<= NGX_SLAB_MAP_SHIFT;

            for (m = (uintptr_t) 1 << NGX_SLAB_MAP_SHIFT, i = 0;
                 m & mask;
                 m <<= 1, i++)
            {
                if (page->slab & m) {
                    continue;
                }

                page->slab |= m;

                if ((page->slab & NGX_SLAB_MAP_MASK) == mask) {
                    prev = ngx_slab_page_prev(page);
                    prev->next = page->next;
                    page->next->prev = page->prev;

                    page->next = NULL;
                    page->prev = NGX_SLAB_BIG;
                }

                p = ngx_slab_page_addr(pool, page) + (i << shift);

                pool->stats[slot].used++;

                goto done;
            }
        }

        ngx_slab_error(pool, NGX_LOG_ALERT, "ngx_slab_alloc(): page is busy");
        ngx_debug_point();
    }

    page = ngx_slab_alloc_pages(pool, 1);

    if (page) {
        if (shift < ngx_slab_exact_shift) {
            bitmap = (uintptr_t *) ngx_slab_page_addr(pool, page);

            n = (ngx_pagesize >> shift) / ((1 << shift) * 8);

            if (n == 0) {
                n = 1;
            }

            /* "n" elements for bitmap, plus one requested */

            for (i = 0; i < (n + 1) / (8 * sizeof(uintptr_t)); i++) {
                bitmap[i] = NGX_SLAB_BUSY;
            }

            m = ((uintptr_t) 1 << ((n + 1) % (8 * sizeof(uintptr_t)))) - 1;
            bitmap[i] = m;

            map = (ngx_pagesize >> shift) / (8 * sizeof(uintptr_t));

            for (i = i + 1; i < map; i++) {
                bitmap[i] = 0;
            }

            page->slab = shift;
            page->next = &slots[slot];
            page->prev = (uintptr_t) &slots[slot] | NGX_SLAB_SMALL;

            slots[slot].next = page;

            pool->stats[slot].total += (ngx_pagesize >> shift) - n;

            p = ngx_slab_page_addr(pool, page) + (n << shift);

            pool->stats[slot].used++;

            goto done;

        } else if (shift == ngx_slab_exact_shift) {

            page->slab = 1;
            page->next = &slots[slot];
            page->prev = (uintptr_t) &slots[slot] | NGX_SLAB_EXACT;

            slots[slot].next = page;

            pool->stats[slot].total += 8 * sizeof(uintptr_t);

            p = ngx_slab_page_addr(pool, page);

            pool->stats[slot].used++;

            goto done;

        } else { /* shift > ngx_slab_exact_shift */

            page->slab = ((uintptr_t) 1 << NGX_SLAB_MAP_SHIFT) | shift;
            page->next = &slots[slot];
            page->prev = (uintptr_t) &slots[slot] | NGX_SLAB_BIG;

            slots[slot].next = page;

            pool->stats[slot].total += ngx_pagesize >> shift;

            p = ngx_slab_page_addr(pool, page);

            pool->stats[slot].used++;

            goto done;
        }
    }

    p = 0;

    pool->stats[slot].fails++;

done:

    ngx_log_debug1(NGX_LOG_DEBUG_ALLOC, ngx_cycle->log, 0,
                   "slab alloc: %p", (void *) p);

    return (void *) p;
}


void *
ngx_slab_calloc(ngx_slab_pool_t *pool, size_t size)
{
    void  *p;

    ngx_shmtx_lock(&pool->mutex);

    p = ngx_slab_calloc_locked(pool, size);

    ngx_shmtx_unlock(&pool->mutex);

    return p;
}


void *
ngx_slab_calloc_locked(ngx_slab_pool_t *pool, size_t size)
{
    void  *p;

    p = ngx_slab_alloc_locked(pool, size);
    if (p) {
        ngx_memzero(p, size);
    }

    return p;
}


void
ngx_slab_free(ngx_slab_pool_t *pool, void *p)
{
    ngx_shmtx_lock(&pool->mutex);

    ngx_slab_free_locked(pool, p);

    ngx_shmtx_unlock(&pool->mutex);
}


void
ngx_slab_free_locked(ngx_slab_pool_t *pool, void *p)
{
    size_t            size;
    uintptr_t         slab, m, *bitmap;
    ngx_uint_t        i, n, type, slot, shift, map;
    ngx_slab_page_t  *slots, *page;

    ngx_log_debug1(NGX_LOG_DEBUG_ALLOC, ngx_cycle->log, 0, "slab free: %p", p);

    if ((u_char *) p < pool->start || (u_char *) p > pool->end) {
        ngx_slab_error(pool, NGX_LOG_ALERT, "ngx_slab_free(): outside of pool");
        goto fail;
    }

    n = ((u_char *) p - pool->start) >> ngx_pagesize_shift;
    page = &pool->pages[n];
    slab = page->slab;
    type = ngx_slab_page_type(page);

    switch (type) {

    case NGX_SLAB_SMALL:

        shift = slab & NGX_SLAB_SHIFT_MASK;
        size = (size_t) 1 << shift;

        if ((uintptr_t) p & (size - 1)) {
            goto wrong_chunk;
        }

        n = ((uintptr_t) p & (ngx_pagesize - 1)) >> shift;
        m = (uintptr_t) 1 << (n % (8 * sizeof(uintptr_t)));
        n /= 8 * sizeof(uintptr_t);
        bitmap = (uintptr_t *)
                             ((uintptr_t) p & ~((uintptr_t) ngx_pagesize - 1));

        if (bitmap[n] & m) {
            slot = shift - pool->min_shift;

            if (page->next == NULL) {
                slots = ngx_slab_slots(pool);

                page->next = slots[slot].next;
                slots[slot].next = page;

                page->prev = (uintptr_t) &slots[slot] | NGX_SLAB_SMALL;
                page->next->prev = (uintptr_t) page | NGX_SLAB_SMALL;
            }

            bitmap[n] &= ~m;

            n = (ngx_pagesize >> shift) / ((1 << shift) * 8);

            if (n == 0) {
                n = 1;
            }

            i = n / (8 * sizeof(uintptr_t));
            m = ((uintptr_t) 1 << (n % (8 * sizeof(uintptr_t)))) - 1;

            if (bitmap[i] & ~m) {
                goto done;
            }

            map = (ngx_pagesize >> shift) / (8 * sizeof(uintptr_t));

            for (i = i + 1; i < map; i++) {
                if (bitmap[i]) {
                    goto done;
                }
            }

            ngx_slab_free_pages(pool, page, 1);

            pool->stats[slot].total -= (ngx_pagesize >> shift) - n;

            goto done;
        }

        goto chunk_already_free;

    case NGX_SLAB_EXACT:

        m = (uintptr_t) 1 <<
                (((uintptr_t) p & (ngx_pagesize - 1)) >> ngx_slab_exact_shift);
        size = ngx_slab_exact_size;

        if ((uintptr_t) p & (size - 1)) {
            goto wrong_chunk;
        }

        if (slab & m) {
            slot = ngx_slab_exact_shift - pool->min_shift;

            if (slab == NGX_SLAB_BUSY) {
                slots = ngx_slab_slots(pool);

                page->next = slots[slot].next;
                slots[slot].next = page;

                page->prev = (uintptr_t) &slots[slot] | NGX_SLAB_EXACT;
                page->next->prev = (uintptr_t) page | NGX_SLAB_EXACT;
            }

            page->slab &= ~m;

            if (page->slab) {
                goto done;
            }

            ngx_slab_free_pages(pool, page, 1);

            pool->stats[slot].total -= 8 * sizeof(uintptr_t);

            goto done;
        }

        goto chunk_already_free;

    case NGX_SLAB_BIG:

        shift = slab & NGX_SLAB_SHIFT_MASK;
        size = (size_t) 1 << shift;

        if ((uintptr_t) p & (size - 1)) {
            goto wrong_chunk;
        }

        m = (uintptr_t) 1 << ((((uintptr_t) p & (ngx_pagesize - 1)) >> shift)
                              + NGX_SLAB_MAP_SHIFT);

        if (slab & m) {
            slot = shift - pool->min_shift;

            if (page->next == NULL) {
                slots = ngx_slab_slots(pool);

                page->next = slots[slot].next;
                slots[slot].next = page;

                page->prev = (uintptr_t) &slots[slot] | NGX_SLAB_BIG;
                page->next->prev = (uintptr_t) page | NGX_SLAB_BIG;
            }

            page->slab &= ~m;

            if (page->slab & NGX_SLAB_MAP_MASK) {
                goto done;
            }

            ngx_slab_free_pages(pool, page, 1);

            pool->stats[slot].total -= ngx_pagesize >> shift;

            goto done;
        }

        goto chunk_already_free;

    case NGX_SLAB_PAGE:

        if ((uintptr_t) p & (ngx_pagesize - 1)) {
            goto wrong_chunk;
        }

        if (!(slab & NGX_SLAB_PAGE_START)) {
            ngx_slab_error(pool, NGX_LOG_ALERT,
                           "ngx_slab_free(): page is already free");
            goto fail;
        }

        if (slab == NGX_SLAB_PAGE_BUSY) {
            ngx_slab_error(pool, NGX_LOG_ALERT,
                           "ngx_slab_free(): pointer to wrong page");
            goto fail;
        }

        size = slab & ~NGX_SLAB_PAGE_START;

        ngx_slab_free_pages(pool, page, size);

        ngx_slab_junk(p, size << ngx_pagesize_shift);

        return;
    }

    /* not reached */

    return;

done:

    pool->stats[slot].used--;

    ngx_slab_junk(p, size);

    return;

wrong_chunk:

    ngx_slab_error(pool, NGX_LOG_ALERT,
                   "ngx_slab_free(): pointer to wrong chunk");

    goto fail;

chunk_already_free:

    ngx_slab_error(pool, NGX_LOG_ALERT,
                   "ngx_slab_free(): chunk is already free");

fail:

    return;
}


static ngx_slab_page_t *
ngx_slab_alloc_pages(ngx_slab_pool_t *pool, ngx_uint_t pages)
{
    ngx_slab_page_t  *page, *p;

    for (page = pool->free.next; page != &pool->free; page = page->next) {

        if (page->slab >= pages) {

            if (page->slab > pages) {
                page[page->slab - 1].prev = (uintptr_t) &page[pages];

                page[pages].slab = page->slab - pages;
                page[pages].next = page->next;
                page[pages].prev = page->prev;

                p = (ngx_slab_page_t *) page->prev;
                p->next = &page[pages];
                page->next->prev = (uintptr_t) &page[pages];

            } else {
                p = (ngx_slab_page_t *) page->prev;
                p->next = page->next;
                page->next->prev = page->prev;
            }

            page->slab = pages | NGX_SLAB_PAGE_START;
            page->next = NULL;
            page->prev = NGX_SLAB_PAGE;

            pool->pfree -= pages;

            if (--pages == 0) {
                return page;
            }

            for (p = page + 1; pages; pages--) {
                p->slab = NGX_SLAB_PAGE_BUSY;
                p->next = NULL;
                p->prev = NGX_SLAB_PAGE;
                p++;
            }

            return page;
        }
    }

    if (pool->log_nomem) {
        ngx_slab_error(pool, NGX_LOG_CRIT,
                       "ngx_slab_alloc() failed: no memory");
    }

    return NULL;
}


static void
ngx_slab_free_pages(ngx_slab_pool_t *pool, ngx_slab_page_t *page,
    ngx_uint_t pages)
{
    ngx_slab_page_t  *prev, *join;

    pool->pfree += pages;

    page->slab = pages--;

    if (pages) {
        ngx_memzero(&page[1], pages * sizeof(ngx_slab_page_t));
    }

    if (page->next) {
        prev = ngx_slab_page_prev(page);
        prev->next = page->next;
        page->next->prev = page->prev;
    }

    join = page + page->slab;

    if (join < pool->last) {

        if (ngx_slab_page_type(join) == NGX_SLAB_PAGE) {

            if (join->next != NULL) {
                pages += join->slab;
                page->slab += join->slab;

                prev = ngx_slab_page_prev(join);
                prev->next = join->next;
                join->next->prev = join->prev;

                join->slab = NGX_SLAB_PAGE_FREE;
                join->next = NULL;
                join->prev = NGX_SLAB_PAGE;
            }
        }
    }

    if (page > pool->pages) {
        join = page - 1;

        if (ngx_slab_page_type(join) == NGX_SLAB_PAGE) {

            if (join->slab == NGX_SLAB_PAGE_FREE) {
                join = ngx_slab_page_prev(join);
            }

            if (join->next != NULL) {
                pages += join->slab;
                join->slab += page->slab;

                prev = ngx_slab_page_prev(join);
                prev->next = join->next;
                join->next->prev = join->prev;

                page->slab = NGX_SLAB_PAGE_FREE;
                page->next = NULL;
                page->prev = NGX_SLAB_PAGE;

                page = join;
            }
        }
    }

    if (pages) {
        page[pages].prev = (uintptr_t) page;
    }

    page->prev = (uintptr_t) &pool->free;
    page->next = pool->free.next;

    page->next->prev = (uintptr_t) page;

    pool->free.next = page;
}


static void
ngx_slab_error(ngx_slab_pool_t *pool, ngx_uint_t level, char *text)
{
    ngx_log_error(level, ngx_cycle->log, 0, "%s%s", text, pool->log_ctx);
}


#if (NGX_EXT)

static ngx_int_t
ngx_slab_write_header(ngx_slab_state_header_t *hdr, ngx_file_t *file)
{
    size_t            len, size;
    ssize_t           n;
    ngx_str_t        *sign;
    ngx_slab_pool_t  *pool;

    u_char            buf[NGX_SLAB_HEADER_LEN];

    pool = (ngx_slab_pool_t *) hdr->addr;
    sign = &hdr->signature;

    size = (u_char *) pool->end - (u_char *) pool;

    /*
     * Keep the fixed header size and the first four hexadecimal fields.
     * Use the padding for the page size and the publishing master pid.
     */

    if (sign->len == 0 || sign->len > sizeof(buf)) {
        return NGX_ERROR;
    }

    hdr->offset = NGX_SLAB_HEADER_LEN + sign->len;

    len = ngx_snprintf(buf, sizeof(buf), "%s;%xL;%xL;%xL;%xL;%xui;%xui;",
                       NGX_SLAB_MAGICK, ngx_slab_addr_to_u64(pool),
                       (uint64_t) size, (uint64_t) hdr->offset,
                       (uint64_t) sign->len, ngx_pagesize, (ngx_uint_t) ngx_pid)
          - buf;

    if (len == sizeof(buf)) {
        return NGX_ERROR;
    }

    ngx_memset(buf + len, '*', sizeof(buf) - len);

    n = ngx_write_file(file, buf, sizeof(buf), 0);
    if (n < 0) {
        ngx_log_error(NGX_LOG_ERR, file->log, ngx_errno,
                      "failed to write slab header into \"%V\"", &file->name);

        return NGX_ERROR;
    }

    n = ngx_write_file(file, sign->data, sign->len, NGX_SLAB_HEADER_LEN);
    if (n < 0) {
        ngx_log_error(NGX_LOG_ERR, file->log, ngx_errno,
                      "failed to write zone signature into \"%V\"",
                      &file->name);

        return NGX_ERROR;
    }

    return NGX_OK;
}


ngx_int_t
ngx_slab_read_header(ngx_slab_state_header_t *hdr, ngx_file_t *file)
{
    u_char     *p, *end;
    ssize_t     n;
    uint64_t    addr, size, off, pagesize;
    ngx_str_t   token, sign;

    u_char      buf[NGX_SLAB_HEADER_LEN];

    n = ngx_read_file(file, buf, sizeof(buf), 0);
    if (n == NGX_ERROR) {
        return NGX_ERROR;
    }

    if ((size_t) n < NGX_SLAB_HEADER_LEN) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "zone file \"%V\" is too small", &file->name);
        return NGX_ERROR;
    }

    p = buf;
    end = buf + n;

    if (ngx_slab_header_next_token(&token, &p, end) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "failed to get magick from zone file \"%V\"",
                      &file->name);
        return NGX_ERROR;
    }

    if (token.len != NGX_SLAB_MAGICK_LEN
        || ngx_strncmp(token.data, NGX_SLAB_MAGICK, NGX_SLAB_MAGICK_LEN) != 0)
    {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "bad magick in zone file \"%V\"", &file->name);
        return NGX_ERROR;
    }

    /* zone address */

    if (ngx_slab_header_next_hexnum(&addr, &p, end, file->log) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "failed to get addr from zone file \"%V\"", &file->name);
        return NGX_ERROR;
    }

    /* zone size */

    if (ngx_slab_header_next_hexnum(&size, &p, end, file->log) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "failed to get size from zone file \"%V\"", &file->name);
        return NGX_ERROR;
    }

    /* data offset in file */

    if (ngx_slab_header_next_hexnum(&off, &p, end, file->log) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "failed to get offset from zone file \"%V\"",
                      &file->name);
        return NGX_ERROR;
    }

    if (ngx_pagesize_shift <= 3
        || ngx_pagesize_shift - 1 > NGX_SLAB_SHIFT_MASK
        || ngx_pagesize != ((ngx_uint_t) 1 << ngx_pagesize_shift)
        || (addr & (ngx_pagesize - 1))
        || size / ngx_pagesize < 2
        || size > NGX_MAX_SIZE_T_VALUE
        || addr > (uintptr_t) -1 - size
        || off > 2 * NGX_SLAB_HEADER_LEN
        || size > NGX_MAX_OFF_T_VALUE - off)
    {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "invalid zone bounds in \"%V\"", &file->name);
        return NGX_ERROR;
    }

    hdr->addr = ngx_slab_u64_to_addr(addr);
    hdr->size = (size_t) size;
    hdr->offset = (off_t) off;

    /* signature len */
    if (ngx_slab_header_next_hexnum(&size, &p, end, file->log) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "failed to get signature length from zone file \"%V\"",
                      &file->name);
        return NGX_ERROR;
    }

    if (hdr->signature.len != size) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "signature differs in size: expected %uz found %uL "
                      "in zone file \"%V\"",
                      hdr->signature.len, size, &file->name);
        return NGX_ERROR;
    }

    /* reuse header buf which is big enough for any practical signature */
    if (size > sizeof(buf)) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "signature length is too big in zone file \"%V\"",
                      &file->name);
        return NGX_ERROR;
    }

    if (off != NGX_SLAB_HEADER_LEN + size) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "invalid zone offset in \"%V\"", &file->name);
        return NGX_ERROR;
    }

    hdr->writer = 0;

    if (p < end && *p != '*') {
        if (ngx_slab_header_next_hexnum(&pagesize, &p, end, file->log)
            != NGX_OK
            || pagesize != ngx_pagesize
            || ngx_slab_header_next_hexnum(&hdr->writer, &p, end, file->log)
               != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, file->log, 0,
                          "invalid zone header in \"%V\"", &file->name);
            return NGX_ERROR;
        }
    }

    while (p < end) {
        if (*p++ != '*') {
            return NGX_ERROR;
        }
    }

    sign.len = (size_t) size;
    sign.data = buf;

    n = ngx_read_file(file, buf, sign.len, NGX_SLAB_HEADER_LEN);
    if (n == NGX_ERROR) {
        return NGX_ERROR;
    }

    if ((size_t) n != sign.len) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "failed to read full signature from zone file \"%V\"",
                      &file->name);
        return NGX_ERROR;
    }

    if (ngx_memcmp(hdr->signature.data, sign.data, sign.len) != 0) {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "the signature differs: expected: \"%V\" found \"%V\" "
                      "in zone file \"%V\"",
                      &hdr->signature, &sign, &file->name);
        return NGX_DECLINED;
    }

    ngx_log_debug5(NGX_LOG_DEBUG_CORE, file->log, 0,
                   "restored zone addr:%p size:%ui off:%O sign:\"%V\" "
                   "from header of zone file \"%V\"",
                   hdr->addr, hdr->size, hdr->offset, &sign, &file->name);

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_slab_header_next_token(ngx_str_t *token, u_char **p, u_char *end)
{
    token->data = *p;

    *p = ngx_strlchr(*p, end, ';');

    if (*p == NULL) {
        return NGX_ERROR;
    }

    token->len = *p - token->data;

    (*p)++;

    return NGX_OK;
}


static ngx_inline ngx_int_t
ngx_slab_header_next_hexnum(uint64_t *res, u_char **p, u_char *end,
    ngx_log_t *log)
{
    u_char     c;
    uint64_t   num, digit, max;
    ngx_str_t  token;

    if (ngx_slab_header_next_token(&token, p, end) != NGX_OK
        || token.len == 0)
    {
        return NGX_ERROR;
    }

    max = (uint64_t) -1;
    num = 0;

    while (token.len--) {
        c = *token.data++;

        if (c >= '0' && c <= '9') {
            digit = c - '0';

        } else if (c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;

        } else if (c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;

        } else {
            ngx_log_error(NGX_LOG_ALERT, log, 0,
                          "shm zone file header number conversion failed");
            return NGX_ERROR;
        }

        if (num > (max - digit) / 16) {
            ngx_log_error(NGX_LOG_ALERT, log, 0,
                          "shm zone file header number conversion failed");
            return NGX_ERROR;
        }

        num = num * 16 + digit;
    }

    if (num == 0) {
        ngx_log_error(NGX_LOG_ALERT, log, 0,
                      "shm zone zero number in file");
        return NGX_ERROR;
    }

    *res = num;

    return NGX_OK;
}


ngx_int_t
ngx_slab_save_pool(ngx_slab_state_header_t *hdr, ngx_file_t *file)
{
    ssize_t           len, n;
    ngx_slab_pool_t  *pool;

    pool = hdr->addr;

    ngx_shmtx_lock(&pool->mutex);

    /* file start with a magic and base address */
    if (ngx_slab_write_header(hdr, file) != NGX_OK) {
        goto failed;
    }

    /* to keep it simple, dump all pool metadata; read will use needed */
    len = (u_char *) pool->start - (u_char *) pool;

    /* next is slab metadata */
    n = ngx_write_file(file, (u_char *) pool, len, hdr->offset);
    if (n < 0) {
        goto failed;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_CORE, file->log, 0,
                   "saved %z bytes metadata at offset %O to zone file \"%V\"",
                   n, hdr->offset, &file->name);

    /* next are slab pages, each at page offset from metadata start */

    if (ngx_slab_save_pages(pool, hdr->offset, file) != NGX_OK) {
        goto failed;
    }

    ngx_shmtx_unlock(&pool->mutex);

    return NGX_OK;

failed:

    ngx_shmtx_unlock(&pool->mutex);

    return NGX_ERROR;
}


static ngx_int_t
ngx_slab_save_pages(ngx_slab_pool_t *pool, off_t header_off, ngx_file_t *file)
{
    void             *page_addr;
    off_t             off;
    ssize_t           n;
    ngx_uint_t        i, npages;
    ngx_slab_page_t  *page;
#if (NGX_DEBUG)
    ngx_uint_t        pages_saved;

    pages_saved = 0;
#endif

    npages = pool->last - pool->pages;

    for (i = 0; i < npages; i++) {

        page = &pool->pages[i];

        if (page->slab == 0) {
            continue;
        }

#if (NGX_DEBUG)
        pages_saved++;
#endif

        page_addr = (void *) ngx_slab_page_addr(pool, page);

        off = (u_char *) page_addr - (u_char *) pool;
        off += header_off;

        n = ngx_write_file(file, (u_char *) page_addr, ngx_pagesize, off);
        if (n != (ssize_t) ngx_pagesize) {
            return NGX_ERROR;
        }
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, file->log, 0,
                   "saved %ui slab pages to zone file \"%V\"",
                   pages_saved, &file->name);

    return NGX_OK;
}


ngx_int_t
ngx_slab_read_pool(ngx_slab_state_header_t *hdr, ngx_file_t *file,
    ngx_slab_pool_t *pool, ngx_slab_pool_t *saved)
{
    size_t     len, pages, start;
    ssize_t    n;
    uintptr_t  base, data, log, end;

    if (pool == NULL || pool->addr != pool || pool->min_shift != 3
        || pool->min_size != ((size_t) 1 << pool->min_shift)
        || ngx_slab_exact_shift < pool->min_shift
        || ngx_slab_read_header(hdr, file) != NGX_OK
        || hdr->size != (size_t) (pool->end - (u_char *) pool))
    {
        return NGX_ERROR;
    }

    if (ngx_fd_info(file->fd, &file->info) == NGX_FILE_ERROR) {
        ngx_log_error(NGX_LOG_ERR, file->log, ngx_errno,
                      ngx_fd_info_n " \"%V\" failed", &file->name);
        return NGX_ERROR;
    }

    if (!ngx_is_file(&file->info)
        || ngx_file_size(&file->info) <= hdr->offset
        || (uint64_t) ngx_file_size(&file->info) > NGX_MAX_SIZE_T_VALUE
        || (uint64_t) (ngx_file_size(&file->info) - hdr->offset) > hdr->size)
    {
        goto invalid;
    }

    /* Also verify the implicit page size of untagged 001 snapshots. */

    len = (size_t) (ngx_file_size(&file->info) - hdr->offset);
    start = pool->start - (u_char *) pool;
    pages = pool->last - pool->pages;

    if (start > len || pages == 0
        || pages > (hdr->size - start) / ngx_pagesize
        || (len - start) % ngx_pagesize != 0
        || (len - start) / ngx_pagesize > pages)
    {
        goto invalid;
    }

    n = ngx_read_file(file, (u_char *) saved, sizeof(ngx_slab_pool_t),
                      hdr->offset);
    if (n != sizeof(ngx_slab_pool_t)) {
        goto invalid;
    }

    /* Compare offsets with the fresh pool, even for a relocated import. */

    base = (uintptr_t) hdr->addr;
    end = base + len;
    data = (uintptr_t) saved->data;
    log = (uintptr_t) saved->log_ctx;

    if (saved->addr != hdr->addr
        || saved->min_shift != pool->min_shift
        || saved->min_size != pool->min_size
        || (uintptr_t) saved->end != base + hdr->size
        || (uintptr_t) saved->start != base + start
        || (uintptr_t) saved->stats - base
           != (uintptr_t) pool->stats - (uintptr_t) pool
        || (uintptr_t) saved->pages - base
           != (uintptr_t) pool->pages - (uintptr_t) pool
        || (uintptr_t) saved->last - base
           != (uintptr_t) pool->last - (uintptr_t) pool
        || saved->pfree > pages
        || (data && (data < base + start || data >= end
                     || (data & (pool->min_size - 1))))
        || (log != base + offsetof(ngx_slab_pool_t, zero)
            && (log < base + start || log >= end)))
    {
        goto invalid;
    }

    return NGX_OK;

invalid:

    ngx_log_error(NGX_LOG_ERR, file->log, 0,
                  "invalid slab layout in zone file \"%V\"", &file->name);

    return NGX_ERROR;
}


ngx_int_t
ngx_slab_restore_pool(ngx_slab_state_header_t *hdr, ngx_file_t *file)
{
    u_char           *p;
    size_t            len;
    ssize_t           n;
    ngx_slab_pool_t   saved, *pool;

    pool = hdr->addr;

    if (ngx_slab_read_pool(hdr, file, pool, &saved) != NGX_OK
        || hdr->addr != pool)
    {
        return NGX_ERROR;
    }

    /* Only the freshly initialized pool supplies destinations and sizes. */

    p = (u_char *) ngx_slab_slots(pool);
    len = (u_char *) pool->last - p;

    ngx_shmtx_lock(&pool->mutex);

    n = ngx_read_file(file, p, len, hdr->offset + (p - (u_char *) pool));

    if (n != (ssize_t) len
        || ngx_slab_read_pages(pool, file, hdr->offset) != NGX_OK
        || ngx_slab_check_pages(pool, &saved) != NGX_OK)
    {
        ngx_log_error(NGX_LOG_ERR, file->log, 0,
                      "invalid slab data in zone file \"%V\"", &file->name);
        ngx_shmtx_unlock(&pool->mutex);
        return NGX_ERROR;
    }

    pool->free.next = saved.free.next;
    pool->pfree = saved.pfree;
    pool->data = saved.data;
    pool->log_ctx = saved.log_ctx;

    ngx_shmtx_unlock(&pool->mutex);

    return NGX_OK;
}


static ngx_int_t
ngx_slab_check_pages(ngx_slab_pool_t *pool, ngx_slab_pool_t *saved)
{
    size_t            len;
    ngx_uint_t        i, n, busy, left, pfree;
    ngx_slab_page_t  *page, *slots;

    left = 0;
    pfree = 0;

    /* Account for every run before walking any links from disk. */

    for (page = pool->pages; page < pool->last; page += n) {

        if (ngx_slab_page_type(page) != NGX_SLAB_PAGE) {
            if (ngx_slab_check_chunks(pool, page) != NGX_OK) {
                return NGX_ERROR;
            }

            n = 1;
            left += (page->next != NULL);
            continue;
        }

        busy = page->slab & NGX_SLAB_PAGE_START;
        n = page->slab & ~NGX_SLAB_PAGE_START;

        if (n == 0 || n > (ngx_uint_t) (pool->last - page)) {
            return NGX_ERROR;
        }

        if (busy != 0) {
            if (page->next != NULL || page->prev != 0) {
                return NGX_ERROR;
            }

        } else {
            if (page->next == NULL) {
                return NGX_ERROR;
            }

            pfree += n;
            left++;
        }

        for (i = 1; i < n; i++) {
            if (page[i].next
                || page[i].slab != (busy ? NGX_SLAB_PAGE_BUSY : 0)
                || (busy && page[i].prev))
            {
                return NGX_ERROR;
            }

            /* Free runs use the last page to coalesce with a neighbor. */

            if (busy == 0) {
                page[i].prev = (i == n - 1) ? (uintptr_t) page : 0;
            }
        }
    }

    if (pfree != saved->pfree
        || ngx_slab_check_list(pool, &pool->free, saved->free.next, 0, &left)
           != NGX_OK)
    {
        return NGX_ERROR;
    }

    slots = ngx_slab_slots(pool);
    n = ngx_pagesize_shift - pool->min_shift;

    for (i = 0; i < n; i++) {
        if (ngx_slab_check_list(pool, &slots[i], slots[i].next,
                                i + pool->min_shift, &left)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        slots[i].prev = 0;
    }

    if (left != 0
        || (saved->data != NULL
            && !ngx_slab_object_size(pool, saved->data)))
    {
        return NGX_ERROR;
    }

    if (saved->log_ctx != &pool->zero) {
        len = ngx_slab_object_size(pool, saved->log_ctx);

        if (len == 0 || ngx_strnlen(saved->log_ctx, len) == len) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_slab_check_chunks(ngx_slab_pool_t *pool, ngx_slab_page_t *page)
{
    uintptr_t   mask, *bitmap;
    ngx_uint_t  i, n, full, shift, type;

    type = ngx_slab_page_type(page);
    shift = page->slab & NGX_SLAB_SHIFT_MASK;

    if (type == NGX_SLAB_EXACT) {
        if (page->slab == 0) {
            return NGX_ERROR;
        }

        full = (page->slab == NGX_SLAB_BUSY);

    } else if (type == NGX_SLAB_BIG) {
        if (shift <= ngx_slab_exact_shift || shift >= ngx_pagesize_shift) {
            return NGX_ERROR;
        }

        mask = ((uintptr_t) 1 << (ngx_pagesize >> shift)) - 1;
        mask <<= NGX_SLAB_MAP_SHIFT;

        if (!(page->slab & mask) || (page->slab & ~mask) != shift) {
            return NGX_ERROR;
        }

        full = ((page->slab & mask) == mask);

    } else {
        if (page->slab != shift || shift < pool->min_shift
            || shift >= ngx_slab_exact_shift)
        {
            return NGX_ERROR;
        }

        bitmap = (uintptr_t *) ngx_slab_page_addr(pool, page);
        n = (ngx_pagesize >> shift) / ((1 << shift) * 8);
        n = ngx_max(n, 1);

        for (i = 0; i < n; i++) {
            mask = (uintptr_t) 1 << (i % (8 * sizeof(uintptr_t)));

            if (!(bitmap[i / (8 * sizeof(uintptr_t))] & mask)) {
                return NGX_ERROR;
            }
        }

        n = (ngx_pagesize >> shift) / (8 * sizeof(uintptr_t));

        for (i = 0; i < n && bitmap[i] == NGX_SLAB_BUSY; i++) { /* void */ }

        full = (i == n);
    }

    if (full != 0) {
        return (page->next == NULL && page->prev == type) ? NGX_OK : NGX_ERROR;
    }

    return page->next != NULL ? NGX_OK : NGX_ERROR;
}


static size_t
ngx_slab_object_size(ngx_slab_pool_t *pool, void *ptr)
{
    size_t            off, size;
    uintptr_t         bits, *bitmap;
    ngx_uint_t        i, n, shift, type;
    ngx_slab_page_t  *page;

    /* The address and page descriptors have already been range checked. */

    off = (uintptr_t) ptr - (uintptr_t) pool->start;
    page = &pool->pages[off >> ngx_pagesize_shift];
    off &= ngx_pagesize - 1;
    type = ngx_slab_page_type(page);

    if (type == NGX_SLAB_PAGE) {
        if (off || !(page->slab & NGX_SLAB_PAGE_START)
            || page->slab == NGX_SLAB_PAGE_BUSY)
        {
            return 0;
        }

        return (page->slab & ~NGX_SLAB_PAGE_START) * ngx_pagesize;
    }

    shift = (type == NGX_SLAB_EXACT) ? ngx_slab_exact_shift
                                     : page->slab & NGX_SLAB_SHIFT_MASK;

    size = (size_t) 1 << shift;

    if (off & (size - 1)) {
        return 0;
    }

    i = off >> shift;

    if (type == NGX_SLAB_SMALL) {
        n = (ngx_pagesize >> shift) / (size * 8);

        if (i < ngx_max(n, 1)) {
            return 0;
        }

        bitmap = (uintptr_t *) ngx_slab_page_addr(pool, page);
        bits = bitmap[i / (8 * sizeof(uintptr_t))];
        i %= 8 * sizeof(uintptr_t);

    } else {
        bits = page->slab;

        if (type == NGX_SLAB_BIG) {
            i += NGX_SLAB_MAP_SHIFT;
        }
    }

    return (bits & ((uintptr_t) 1 << i)) ? size : 0;
}


static ngx_int_t
ngx_slab_check_list(ngx_slab_pool_t *pool, ngx_slab_page_t *head,
    ngx_slab_page_t *page, ngx_uint_t shift, ngx_uint_t *left)
{
    uintptr_t         off;
    ngx_uint_t        type, size;
    ngx_slab_page_t  *prev;

    prev = head;

    while (page != head) {
        off = (uintptr_t) page - (uintptr_t) pool->pages;

        if (*left == 0 || (uintptr_t) page < (uintptr_t) pool->pages
            || (uintptr_t) page >= (uintptr_t) pool->last
            || off % sizeof(ngx_slab_page_t) != 0)
        {
            return NGX_ERROR;
        }

        page = pool->pages + off / sizeof(ngx_slab_page_t);

        if (ngx_slab_page_prev(page) != prev || page->next == NULL) {
            return NGX_ERROR;
        }

        type = ngx_slab_page_type(page);

        if (type == NGX_SLAB_PAGE) {
            size = 0;

        } else if (type == NGX_SLAB_EXACT) {
            size = ngx_slab_exact_shift;

        } else {
            size = page->slab & NGX_SLAB_SHIFT_MASK;
        }

        if (size != shift) {
            return NGX_ERROR;
        }

        (*left)--;
        prev = page;
        page = page->next;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_slab_read_pages(ngx_slab_pool_t *pool, ngx_file_t *file, off_t meta_offset)
{
    void             *page_addr;
    off_t             off;
    ssize_t           n;
    ngx_uint_t        i, npages;
    ngx_slab_page_t  *page;
#if (NGX_DEBUG)
    ngx_uint_t        pages_read;

    pages_read = 0;
#endif

    npages = pool->last - pool->pages;

    for (i = 0; i < npages; i++) {

        page = &pool->pages[i];

        if (page->slab == 0) {
            continue;
        }

        page_addr = (void *) ngx_slab_page_addr(pool, page);

        off = (u_char *) page_addr - (u_char *) pool;
        off += meta_offset;

        if (off > ngx_file_size(&file->info) - (off_t) ngx_pagesize) {
            return NGX_ERROR;
        }

        n = ngx_read_file(file, (u_char *) page_addr, ngx_pagesize, off);
        if (n != (ssize_t) ngx_pagesize) {
            ngx_log_error(NGX_LOG_ALERT, file->log, 0,
                          "failed to read page at offset %O "
                          "from zone file \"%V\"", off, &file->name);

            return NGX_ERROR;
        }

#if (NGX_DEBUG)
        pages_read++;
#endif
    }

    ngx_log_debug2(NGX_LOG_DEBUG_CORE, file->log, 0,
                   "restored %ui slab pages from zone file \"%V\"",
                   pages_read, &file->name);

    return NGX_OK;
}


#endif
