/*
 * Copyright (c) The Sovereignty integration authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */
#ifndef SOVEREIGNTY_MLDSA_TASK_POLICY_H
#define SOVEREIGNTY_MLDSA_TASK_POLICY_H
#define SOV_MLDSA_SET_44 44u
#define SOV_MLDSA_SET_65 65u
#define SOV_MLDSA_SET_87 87u
#define SOV_MLDSA_MASK_44 0x01u
#define SOV_MLDSA_MASK_65 0x02u
#define SOV_MLDSA_MASK_87 0x04u
#define SOV_MLDSA_MASK_ALL (SOV_MLDSA_MASK_44 | SOV_MLDSA_MASK_65 | SOV_MLDSA_MASK_87)
typedef enum {
  SOV_MLDSA_POLICY_OK = 0,
  SOV_MLDSA_POLICY_INVALID = -1,
  SOV_MLDSA_POLICY_NO_IMPLEMENTATION = -2
} sov_mldsa_policy_status;
typedef struct {
  const char *task_id;
  const char *policy_version;
  const char *authorization_ref;
  unsigned int minimum_parameter_set;
  unsigned int permitted_parameter_sets;
  unsigned int available_parameter_sets;
} sov_mldsa_task_policy;
typedef struct {
  unsigned int parameter_set;
  unsigned int used_fallback;
} sov_mldsa_selection;
/* Caller authenticates policy first. Lower sets require explicit allow-list permission. */
sov_mldsa_policy_status
sov_mldsa_select_parameter_set(const sov_mldsa_task_policy *policy,
                               sov_mldsa_selection *selection);
#endif
