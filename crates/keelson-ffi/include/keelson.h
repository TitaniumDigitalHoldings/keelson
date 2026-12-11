/*
 * C interface to the Keelson update agent (crates/keelson-ffi).
 * One handle per process; no function may be called on the same handle
 * from two threads at once.
 */
#ifndef KEELSON_H
#define KEELSON_H

#include <stddef.h>

typedef struct Keelson Keelson;

/* Opens the agent from its JSON configuration, for a service that runs as
 * service_uid:service_gid. Returns NULL on failure and writes a
 * NUL-terminated reason into error (error_len bytes at most). */
Keelson *keelson_open(const char *config_path, int service_uid, int service_gid,
                      char *error, size_t error_len);

/* Runs one update check. 0: the check ran (see the status); -1: failure. */
int keelson_check(Keelson *handle);

/* Health report from the service, naming the slot it was started from
 * ("slot-a" or "slot-b"). 0: handled; -1: failure. */
int keelson_healthy(Keelson *handle, const char *slot);

/* Call about once a second: keeps the current link where the state says
 * and ends an expired trial. 1: rolled back; 0: nothing to do; -1: failure. */
int keelson_tick(Keelson *handle);

/* Writes the NUL-terminated status text into buf (len bytes, truncated to
 * fit) and returns the full text length without the NUL. */
size_t keelson_status(const Keelson *handle, char *buf, size_t len);

/* Frees the handle. NULL is ignored. */
void keelson_close(Keelson *handle);

#endif
