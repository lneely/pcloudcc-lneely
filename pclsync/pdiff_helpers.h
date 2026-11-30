/*
 * pdiff_helpers.h — pure, separately-compilable helpers extracted from
 * pdiff.c to enable unit testing without the full diff/sync stack.
 *
 * Included by pdiff.c and by tests/unit-tests/test_pdiff_helpers.c.
 */
#ifndef PDIFF_HELPERS_H
#define PDIFF_HELPERS_H

#include <stdint.h>
#include <string.h>

#include "papi.h"        /* binresult, papi_find_result2, papi_check_result2, PARAM_* */
#include "pfoldersync.h" /* PSYNC_FOLDER_FLAG_*, psync_folderid_t */
#include "pmem.h"        /* pmem_free, PMEM_SUBSYS_SYNC */
#include "psql.h"        /* psync_full_result_int, psync_sql_res */
#include "putil.h"       /* VAR_ARRAY, putil_strdup */

/*
 * pdiff_check_active_subscribtion — return 1 if 'res' contains a
 * "lastsubscription" hash whose "status" field equals "active"; 0 otherwise.
 *
 * The name preserves the original typo from pdiff.c.
 * Reads the binresult tree only; no network I/O or side effects.
 */
int pdiff_check_active_subscribtion(const binresult *res);

/*
 * pdiff_extract_meta_folder_flags — compute the PSYNC_FOLDER_FLAG_*
 * bitmask from a metadata binresult hash.
 *
 * Pure function: no side effects, no I/O.
 */
uint64_t pdiff_extract_meta_folder_flags(const binresult *meta);

/*
 * pdiff_group_results_by_col — reorder rows of r1 and r2 in-place so that
 * every (r1[i], r2[j]) pair sharing the same value in column `col` appears
 * at position l, starting from l=0.  Both arrays must have identical col
 * counts (asserted).
 */
void pdiff_group_results_by_col(psync_full_result_int *restrict r1,
                                psync_full_result_int *restrict r2,
                                uint32_t col);

/*
 * pdiff_cmp_folderid — qsort-compatible comparator for psync_folderid_t
 * arrays.  Compares pointer addresses (faithfully extracted from pdiff.c).
 * Returns -1, 0, or 1.
 */
int pdiff_cmp_folderid(const void *ptr1, const void *ptr2);

/*
 * pdiff_bind_meta — bind file metadata fields from 'meta' into prepared
 * statement 'res', starting at parameter index 'off'.
 * Returns the updated offset (off + number of fields bound = off + 20).
 */
int pdiff_bind_meta(psync_sql_res *res, const binresult *meta, int off);

/*
 * Login error fallback decisions for get_connected_socket().
 *
 * PDIFF_LOGIN_ACTION_NONE        — proceed with normal error handling.
 * PDIFF_LOGIN_ACTION_RETRY_PLAIN — disable digest auth and retry with plain
 *                                  password (only over TLS or on 2237).
 * PDIFF_LOGIN_ACTION_RETRY_ALT_REGION — switch to the alternate pCloud region
 *                                       (EU <-> US) once and retry.
 */
typedef enum {
  PDIFF_LOGIN_ACTION_NONE = 0,
  PDIFF_LOGIN_ACTION_RETRY_PLAIN = 1,
  PDIFF_LOGIN_ACTION_RETRY_ALT_REGION = 2
} pdiff_login_action_t;

/*
 * pdiff_login_error_action — decide whether a failed login/userinfo response
 * should immediately retry with plain password or with the alternate region.
 *
 * Pure function: no side effects, no I/O.
 */
pdiff_login_action_t pdiff_login_error_action(uint64_t result,
                                              int used_digest,
                                              int used_user_pass,
                                              int usessl,
                                              int tried_alt_region);

/*
 * pdiff_alt_apiserver — given the current binapi hostname, return the
 * alternate pCloud region's binapi hostname and write its location ID into
 * *alt_locationid (if non-NULL).  Returns NULL if current_apiserver is not a
 * recognized EU/US pCloud binapi host.
 */
const char *pdiff_alt_apiserver(const char *current_apiserver,
                                uint32_t *alt_locationid);

#endif /* PDIFF_HELPERS_H */
