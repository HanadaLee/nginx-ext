
/*
 * Copyright (C) Hanada
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_http_proxy_module.h>


#if (NGX_EXT)


#define NGX_HTTP_PROXY_DYNAMIC_KEY_MAX         2048


typedef struct {
    ngx_uint_t                        max;
    ngx_msec_t                        time;
    ngx_msec_t                        timeout;
    ngx_uint_t                        idle;
    ngx_uint_t                        closing;
    ngx_rbtree_t                      sockets;
    ngx_rbtree_node_t                 socket_sentinel;
    ngx_queue_t                       lru;

    ngx_http_proxy_dynamic_check_pt   check;
} ngx_http_proxy_dynamic_pool_t;


typedef struct {
    ngx_uint_t                        requests;
} ngx_http_proxy_dynamic_loc_conf_t;


typedef struct {
    ngx_str_node_t                    node;
    ngx_queue_t                       queue;
    ngx_connection_t                 *connection;
    ngx_http_proxy_dynamic_pool_t    *owner;
    unsigned                          closing:1;
} ngx_http_proxy_dynamic_idle_t;


typedef struct {
    ngx_http_request_t               *request;
    ngx_http_proxy_dynamic_pool_t    *pool;
    void                             *data;
    ngx_event_get_peer_pt             get;
    ngx_event_free_peer_pt            free;
    ngx_event_notify_peer_pt          notify;
    ngx_str_t                         key;
    ngx_http_proxy_dynamic_idle_t    *borrowed;
    ngx_uint_t                        requests;
    unsigned                          stale:1;
} ngx_http_proxy_dynamic_peer_t;


static void *ngx_http_proxy_dynamic_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_proxy_dynamic_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_proxy_dynamic_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_proxy_dynamic_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);

static ngx_int_t ngx_http_proxy_dynamic_get_peer(ngx_peer_connection_t *pc,
    void *data);
static void ngx_http_proxy_dynamic_free_peer(ngx_peer_connection_t *pc,
    void *data, ngx_uint_t state);
static void ngx_http_proxy_dynamic_notify_peer(ngx_peer_connection_t *pc,
    void *data, ngx_uint_t type);
static void ngx_http_proxy_dynamic_close_connection(ngx_connection_t *c);
static void ngx_http_proxy_dynamic_idle_read_handler(ngx_event_t *ev);
static void ngx_http_proxy_dynamic_dummy_write_handler(ngx_event_t *ev);

#if (NGX_HTTP_SSL)
static time_t ngx_http_proxy_dynamic_ssl_peer_valid_until(ngx_connection_t *c);
#endif


static ngx_command_t  ngx_http_proxy_dynamic_commands[] = {

    { ngx_string("proxy_dynamic_keepalive"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_proxy_dynamic_pool_t, max),
      NULL },

    { ngx_string("proxy_dynamic_keepalive_requests"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_proxy_dynamic_loc_conf_t, requests),
      NULL },

    { ngx_string("proxy_dynamic_keepalive_time"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_proxy_dynamic_pool_t, time),
      NULL },

    { ngx_string("proxy_dynamic_keepalive_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_proxy_dynamic_pool_t, timeout),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_proxy_dynamic_module_ctx = {
    NULL,                                    /* preconfiguration */
    NULL,                                    /* postconfiguration */

    ngx_http_proxy_dynamic_create_main_conf, /* create main configuration */
    ngx_http_proxy_dynamic_init_main_conf,   /* init main configuration */

    NULL,                                    /* create server configuration */
    NULL,                                    /* merge server configuration */

    ngx_http_proxy_dynamic_create_loc_conf,  /* create location configuration */
    ngx_http_proxy_dynamic_merge_loc_conf    /* merge location configuration */
};


ngx_module_t  ngx_http_proxy_dynamic_module = {
    NGX_MODULE_V1,
    &ngx_http_proxy_dynamic_module_ctx,      /* module context */
    ngx_http_proxy_dynamic_commands,         /* module directives */
    NGX_HTTP_MODULE,                         /* module type */
    NULL,                                    /* init master */
    NULL,                                    /* init module */
    NULL,                                    /* init process */
    NULL,                                    /* init thread */
    NULL,                                    /* exit thread */
    NULL,                                    /* exit process */
    NULL,                                    /* exit master */
    NGX_MODULE_V1_PADDING
};


static void *
ngx_http_proxy_dynamic_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_proxy_dynamic_pool_t  *pool;

    pool = ngx_pcalloc(cf->pool, sizeof(ngx_http_proxy_dynamic_pool_t));
    if (pool == NULL) {
        return NULL;
    }

    pool->max = NGX_CONF_UNSET_UINT;
    pool->time = NGX_CONF_UNSET_MSEC;
    pool->timeout = NGX_CONF_UNSET_MSEC;

    return pool;
}


static char *
ngx_http_proxy_dynamic_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_proxy_dynamic_pool_t  *pool = conf;

    ngx_conf_init_uint_value(pool->max, 0);
    ngx_conf_init_msec_value(pool->time, 3600000);
    ngx_conf_init_msec_value(pool->timeout, 60000);

    if (pool->max == 0) {
        return NGX_CONF_OK;
    }

    ngx_queue_init(&pool->lru);
    ngx_rbtree_init(&pool->sockets, &pool->socket_sentinel,
                    ngx_str_rbtree_insert_value);

    return NGX_CONF_OK;
}


static void *
ngx_http_proxy_dynamic_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_proxy_dynamic_loc_conf_t  *conf;

    conf = ngx_palloc(cf->pool, sizeof(ngx_http_proxy_dynamic_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->requests = NGX_CONF_UNSET_UINT;

    return conf;
}


static char *
ngx_http_proxy_dynamic_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_proxy_dynamic_loc_conf_t  *prev = parent;
    ngx_http_proxy_dynamic_loc_conf_t  *conf = child;

    ngx_conf_merge_uint_value(conf->requests, prev->requests, 1000);

    return NGX_CONF_OK;
}


void
ngx_http_proxy_dynamic_set_reuse_check(ngx_conf_t *cf,
    ngx_http_proxy_dynamic_check_pt check)
{
    ngx_http_proxy_dynamic_pool_t  *pool;

    pool = ngx_http_conf_get_module_main_conf(cf,
                                              ngx_http_proxy_dynamic_module);
    pool->check = check;
}


static ngx_int_t
ngx_http_proxy_dynamic_header_equals(ngx_str_t *value, const char *s,
    size_t len)
{
    return value->len == len
           && ngx_strncasecmp(value->data, (u_char *) s, len) == 0;
}


ngx_int_t
ngx_http_proxy_dynamic_init_peer(ngx_http_request_t *r)
{
    ngx_uint_t                          i, requests;
    ngx_table_elt_t                    *h;
    ngx_list_part_t                    *part;
    ngx_http_upstream_t                *u;
    ngx_http_proxy_ctx_t               *ctx;
    ngx_http_proxy_dynamic_peer_t      *dp;
    ngx_http_proxy_dynamic_loc_conf_t  *dlcf;
    ngx_http_proxy_dynamic_pool_t      *pool;

    pool = ngx_http_get_module_main_conf(r, ngx_http_proxy_dynamic_module);
    if (pool->max == 0) {
        return NGX_OK;
    }

    u = r->upstream;
    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_dynamic_module);

    requests = (dlcf->requests > 1) ? dlcf->requests : 0;

#if (NGX_HTTP_SSL)
    if (u->ssl && u->conf->ssl_certificate
        && u->conf->ssl_certificate->value.len)
    {
        requests = 0;
    }
#endif

    if (u->resolved->sockaddr && u->resolved->sockaddr->sa_family != AF_INET
#if (NGX_HAVE_INET6)
        && u->resolved->sockaddr->sa_family != AF_INET6
#endif
       )
    {
        return NGX_OK;
    }

    if (!requests || (pool->check && !pool->check(r))) {
        return NGX_OK;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);
    part = &ctx->headers_in.part;
    h = part->elts;

    for (i = 0; /* void */ ; i++) {
        if (i == part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (!h[i].hash) {
            continue;
        }

        if (ngx_http_proxy_dynamic_header_equals(&h[i].key, "Host", 4)
            || ngx_http_proxy_dynamic_header_equals(&h[i].key, "Upgrade", 7))
        {
            return NGX_OK;
        }

        if (ngx_http_proxy_dynamic_header_equals(&h[i].key, "Connection", 10)) {
            if (!ngx_http_proxy_dynamic_header_equals(&h[i].value,
                                                      "keep-alive", 10))
            {
                requests = 0;
            }
        }

        if (ngx_http_proxy_dynamic_header_equals(&h[i].key, "Authorization", 13)
            || ngx_http_proxy_dynamic_header_equals(&h[i].key,
                                                    "Proxy-Authorization", 19))
        {
            if ((h[i].value.len >= 4
                 && ngx_strncasecmp(h[i].value.data, (u_char *) "NTLM", 4)
                    == 0)
                || (h[i].value.len >= 9
                    && ngx_strncasecmp(h[i].value.data,
                                       (u_char *) "Negotiate", 9) == 0))
            {
                return NGX_OK;
            }
        }
    }

    if (!requests) {
        return NGX_OK;
    }

    dp = ngx_pcalloc(r->pool, sizeof(ngx_http_proxy_dynamic_peer_t));
    if (dp == NULL) {
        return NGX_OK;
    }

    dp->request = r;
    dp->pool = pool;
    dp->requests = requests;
    dp->data = u->peer.data;
    dp->get = u->peer.get;
    dp->free = u->peer.free;
    dp->notify = u->peer.notify;
    u->peer.data = dp;
    u->peer.get = ngx_http_proxy_dynamic_get_peer;
    u->peer.free = ngx_http_proxy_dynamic_free_peer;
    u->peer.notify = dp->notify ? ngx_http_proxy_dynamic_notify_peer : NULL;

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_dynamic_build_key(ngx_pool_t *pool, ngx_str_t *key,
    ngx_str_t *parts, ngx_uint_t n)
{
    u_char     *p;
    size_t      len;
    ngx_uint_t  i;

    len = n * sizeof(size_t);

    for (i = 0; i < n; i++) {
        if (parts[i].len > NGX_HTTP_PROXY_DYNAMIC_KEY_MAX - len) {
            return NGX_DECLINED;
        }

        len += parts[i].len;
    }

    p = ngx_pnalloc(pool, len);
    if (p == NULL) {
        return NGX_DECLINED;
    }

    key->data = p;
    key->len = len;

    for (i = 0; i < n; i++) {
        p = ngx_cpymem(p, &parts[i].len, sizeof(size_t));
        if (parts[i].len) {
            p = ngx_cpymem(p, parts[i].data, parts[i].len);
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_proxy_dynamic_get_peer(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_proxy_dynamic_peer_t  *dp = data;

    ngx_int_t                       rc;
    ngx_uint_t                      options[5];
    ngx_str_t                       parts[7];
    ngx_connection_t               *c;
    ngx_http_upstream_t            *u;
    ngx_http_proxy_dynamic_idle_t  *item;

#if (NGX_HTTP_SSL)
    SSL_CTX                  *ctx;
#endif

    rc = dp->get(pc, dp->data);
    if (rc != NGX_OK || !dp->requests) {
        return rc;
    }

    dp->key.len = 0;
    dp->borrowed = NULL;
    if (pc->sockaddr->sa_family != AF_INET
#if (NGX_HAVE_INET6)
        && pc->sockaddr->sa_family != AF_INET6
#endif
       )
    {
        return NGX_OK;
    }

    u = dp->request->upstream;
    ngx_memzero(parts, sizeof(parts));
    ngx_memzero(options, sizeof(options));

    options[0] = pc->transparent;
    options[1] = pc->so_keepalive;
    options[2] = u->resolved->port;
    parts[0].data = (u_char *) pc->sockaddr;
    parts[0].len = pc->socklen;
    if (pc->local) {
        parts[1].data = (u_char *) pc->local->sockaddr;
        parts[1].len = pc->local->socklen;
    }

    parts[2] = u->resolved->host;
    parts[3].data = (u_char *) options;
    parts[3].len = sizeof(options);

#if (NGX_HTTP_SSL)
    if (u->ssl) {
        /* make $upstream_addr available to SSL name evaluation */
        u->state->peer = pc->name;

        if (ngx_http_upstream_prepare_ssl_name(dp->request, u) != NGX_OK) {
            return NGX_ERROR;
        }

        ctx = u->conf->ssl->ctx;
        parts[4].data = (u_char *) &ctx;
        parts[4].len = sizeof(ctx);
        parts[5] = u->ssl_name;
        parts[6] = u->ssl_alpn_protocol;
        options[3] = u->ssl_sni;
        options[4] = u->conf->ssl_verify;
    }
#endif

    if (ngx_http_proxy_dynamic_build_key(dp->request->pool, &dp->key, parts, 7)
        != NGX_OK)
    {
        return NGX_OK;
    }

    if (dp->stale) {
        dp->stale = 0;
        return NGX_OK;
    }

    item = (ngx_http_proxy_dynamic_idle_t *) ngx_str_rbtree_lookup(
               &dp->pool->sockets, &dp->key,
               ngx_crc32_short(dp->key.data, dp->key.len));
    if (item == NULL) {
        return NGX_OK;
    }

    c = item->connection;
    ngx_rbtree_delete(&dp->pool->sockets, &item->node.node);
    ngx_queue_remove(&item->queue);
    dp->pool->idle--;
    if (c->close || c->read->timedout || c->requests >= dp->requests
        || ngx_current_msec - c->start_time >= dp->pool->time
#if (NGX_HTTP_SSL)
        || (c->ssl && u->conf->ssl_verify
            && ngx_http_proxy_dynamic_ssl_peer_valid_until(c) <= ngx_time())
#endif
       )
    {
        ngx_http_proxy_dynamic_close_connection(c);
        return NGX_OK;
    }

    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    ngx_reusable_connection(c, 0);
    c->idle = 0;
    c->sent = 0;
    c->data = NULL;

    c->log = pc->log;
    c->read->log = pc->log;
    c->write->log = pc->log;
    c->pool->log = pc->log;

    dp->borrowed = item;

    pc->connection = c;
    pc->cached = 1;

    return NGX_DONE;
}


static void
ngx_http_proxy_dynamic_free_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state)
{
    ngx_http_proxy_dynamic_peer_t  *dp = data;

    ngx_uint_t                      valid;
    ngx_connection_t               *c;
    ngx_http_upstream_t            *u;
    ngx_http_proxy_dynamic_idle_t  *item;
    ngx_http_proxy_dynamic_pool_t  *pool;

    u = dp->request->upstream;
    pool = dp->pool;
    c = pc->connection;

    valid = !(state & NGX_PEER_FAILED) && c != NULL
            && u->headers_in.status_n >= 200 && u->headers_in.status_n != 401
            && u->headers_in.status_n != 407 && !u->headers_in.www_authenticate;
    if (pc->cached && (state & NGX_PEER_FAILED)) {
        dp->stale = 1;
    }

    if (!valid || !dp->key.len || !u->keepalive || !u->request_body_sent
        || c->close || c->read->eof || c->read->error || c->read->timedout
        || c->write->error || c->write->timedout || ngx_exiting || ngx_terminate
        || c->requests >= dp->requests
        || ngx_current_msec - c->start_time >= pool->time
        || ngx_handle_read_event(c->read, 0) != NGX_OK)
    {
        goto done;
    }

    if (pool->closing == pool->max) {
        goto done;
    }

    if (pool->idle + pool->closing >= pool->max) {
        item = ngx_queue_data(ngx_queue_last(&pool->lru),
                              ngx_http_proxy_dynamic_idle_t, queue);
        ngx_rbtree_delete(&pool->sockets, &item->node.node);
        ngx_queue_remove(&item->queue);
        pool->idle--;
        ngx_http_proxy_dynamic_close_connection(item->connection);
        if (pool->idle + pool->closing >= pool->max) {
            goto done;
        }
    }

    item = dp->borrowed;
    if (item == NULL) {
        item = ngx_palloc(c->pool, sizeof(*item) + dp->key.len);
        if (item == NULL) {
            goto done;
        }

        item->node.str.data = (u_char *) (item + 1);
        ngx_memcpy(item->node.str.data, dp->key.data, dp->key.len);
        item->node.str.len = dp->key.len;
        item->connection = c;
        item->owner = pool;
        item->closing = 0;
    }

    item->node.node.key = ngx_crc32_short(dp->key.data, dp->key.len);
    ngx_rbtree_insert(&pool->sockets, &item->node.node);
    ngx_queue_insert_head(&pool->lru, &item->queue);
    pool->idle++;
    dp->borrowed = NULL;
    pc->connection = NULL;

    c->data = item;
    c->idle = 1;

    c->log = ngx_cycle->log;
    c->pool->log = c->log;
    c->read->log = c->log;
    c->write->log = c->log;
    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    c->read->handler = ngx_http_proxy_dynamic_idle_read_handler;
    c->write->handler = ngx_http_proxy_dynamic_dummy_write_handler;
    c->read->delayed = 0;

    ngx_add_timer(c->read, pool->timeout);
    ngx_reusable_connection(c, 1);
    if (c->read->ready) {
        ngx_http_proxy_dynamic_idle_read_handler(c->read);
    }

done:

    dp->free(pc, dp->data, state);
}


static void
ngx_http_proxy_dynamic_notify_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t type)
{
    ngx_http_proxy_dynamic_peer_t  *dp = data;

    dp->notify(pc, dp->data, type);
}


static void
ngx_http_proxy_dynamic_dummy_write_handler(ngx_event_t *ev)
{
    return;
}


static void
ngx_http_proxy_dynamic_idle_read_handler(ngx_event_t *ev)
{
    ngx_connection_t               *c;
    char                            buf[1];
    int                             n;
    ngx_http_proxy_dynamic_idle_t  *item;
    ngx_http_proxy_dynamic_pool_t  *pool;

    c = ev->data;
    if (!c->close && !ev->timedout) {
        n = recv(c->fd, buf, 1, MSG_PEEK);
        if (n == -1 && ngx_socket_errno == NGX_EAGAIN) {
            ev->ready = 0;
            if (ngx_handle_read_event(ev, 0) == NGX_OK) {
                return;
            }
        }
    }

    item = c->data;
    pool = item->owner;
    ngx_rbtree_delete(&pool->sockets, &item->node.node);
    ngx_queue_remove(&item->queue);
    pool->idle--;
    ngx_http_proxy_dynamic_close_connection(c);
}


static void
ngx_http_proxy_dynamic_close_connection(ngx_connection_t *c)
{
#if (NGX_HTTP_SSL)
    ngx_http_proxy_dynamic_idle_t  *item;
    ngx_http_proxy_dynamic_pool_t  *pool;
#endif

    ngx_reusable_connection(c, 0);

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        item = c->data;
        pool = item->owner;
        if (!item->closing) {
            item->closing = 1;
            pool->closing++;
        }

        c->ssl->no_wait_shutdown = 1;
        c->ssl->no_send_shutdown = 1;
        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            c->ssl->handler = ngx_http_proxy_dynamic_close_connection;
            return;
        }

        pool->closing--;
    }
#endif

    ngx_destroy_pool(c->pool);
    ngx_close_connection(c);
}

#if (NGX_HTTP_SSL)

static time_t
ngx_http_proxy_dynamic_ssl_peer_valid_until(ngx_connection_t *c)
{
#if (OPENSSL_VERSION_NUMBER >= 0x10100000L && !defined LIBRESSL_VERSION_NUMBER \
     && !defined OPENSSL_IS_BORINGSSL && !defined OPENSSL_IS_AWSLC)
    int     i, days, seconds;
    time_t  limit, now;
    X509   *cert;
    STACK_OF(X509)         *chain;

    now = ngx_time();
    limit = now + 86400;

    chain = SSL_get0_verified_chain(c->ssl->connection);
    if (chain == NULL || sk_X509_num(chain) == 0) {
        return 0;
    }

    for (i = 0; i < sk_X509_num(chain); i++) {
        cert = sk_X509_value(chain, i);
        if (!ASN1_TIME_diff(&days, &seconds, NULL, X509_get0_notAfter(cert))
            || days < 0 || seconds < 0)
        {
            return 0;
        }

        if (days == 0) {
            limit = ngx_min(limit, now + seconds);
        }
    }

    return limit;

#else

    return 0;

#endif
}


#endif


#endif
