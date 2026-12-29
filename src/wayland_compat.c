/*
 * Stops GTK older than 4.20 from crashing when the desktop offers
 * version 6 of the linux-dmabuf protocol.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Highest version that these GTK releases handle. */
#define DMABUF_MAX_VERSION 5

struct wl_proxy;
struct wl_registry;

struct registry_listener {
    void (*global)(void *, struct wl_registry *, uint32_t, const char *, uint32_t);
    void (*global_remove)(void *, struct wl_registry *, uint32_t);
};

struct wrapped {
    const struct registry_listener *listener;
    void *data;
};

extern unsigned int gtk_get_major_version(void);
extern unsigned int gtk_get_minor_version(void);

static void on_global(void *data, struct wl_registry *registry, uint32_t name,
                      const char *interface, uint32_t version)
{
    struct wrapped *w = data;

    if (version > DMABUF_MAX_VERSION && strcmp(interface, "zwp_linux_dmabuf_v1") == 0)
        version = DMABUF_MAX_VERSION;
    w->listener->global(w->data, registry, name, interface, version);
}

static void on_global_remove(void *data, struct wl_registry *registry, uint32_t name)
{
    struct wrapped *w = data;

    if (w->listener->global_remove)
        w->listener->global_remove(w->data, registry, name);
}

static const struct registry_listener wrapper = { on_global, on_global_remove };

/* Replaces the libwayland-client function with the same name. */
__attribute__((visibility("default")))
int wl_proxy_add_listener(struct wl_proxy *proxy, void (**implementation)(void), void *data)
{
    int (*next)(struct wl_proxy *, void (**)(void), void *);
    const char *(*get_class)(struct wl_proxy *);
    struct wrapped *w;
    int result;

    *(void **)&next = dlsym(RTLD_NEXT, "wl_proxy_add_listener");
    *(void **)&get_class = dlsym(RTLD_NEXT, "wl_proxy_get_class");
    if (!next) {
        errno = ENOSYS;
        return -1;
    }
    if (!get_class || gtk_get_major_version() != 4 || gtk_get_minor_version() >= 20 ||
        strcmp(get_class(proxy), "wl_registry") != 0)
        return next(proxy, implementation, data);

    /* Lives as long as the registry, which is until the app exits. */
    w = malloc(sizeof *w);
    if (!w)
        return -1;
    w->listener = (const struct registry_listener *)implementation;
    w->data = data;
    result = next(proxy, (void (**)(void))&wrapper, w);
    if (result != 0)
        free(w);
    return result;
}
