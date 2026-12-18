/*
 * Copyright (c) The Sovereignty integration authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */
#include "task_policy.h"
static int sov_string_present(const char *value)
{
  return value != (const char *)0 && value[0] != '\0';
}
static unsigned int sov_mask_for_set(unsigned int parameter_set)
{
  if (parameter_set == SOV_MLDSA_SET_44) return SOV_MLDSA_MASK_44;
  if (parameter_set == SOV_MLDSA_SET_65) return SOV_MLDSA_MASK_65;
  if (parameter_set == SOV_MLDSA_SET_87) return SOV_MLDSA_MASK_87;
  return 0u;
}
sov_mldsa_policy_status
sov_mldsa_select_parameter_set(const sov_mldsa_task_policy *policy,
                               sov_mldsa_selection *selection)
{
  static const unsigned int preference[] = {
    SOV_MLDSA_SET_87, SOV_MLDSA_SET_65, SOV_MLDSA_SET_44
  };
  unsigned int i;
  unsigned int higher_permitted_unavailable = 0u;
  if (policy == (const sov_mldsa_task_policy *)0 ||
      selection == (sov_mldsa_selection *)0) return SOV_MLDSA_POLICY_INVALID;
  selection->parameter_set = 0u;
  selection->used_fallback = 0u;
  if (!sov_string_present(policy->task_id) ||
      !sov_string_present(policy->policy_version) ||
      !sov_string_present(policy->authorization_ref) ||
      sov_mask_for_set(policy->minimum_parameter_set) == 0u ||
      policy->permitted_parameter_sets == 0u ||
      (policy->permitted_parameter_sets & ~SOV_MLDSA_MASK_ALL) != 0u ||
      (policy->available_parameter_sets & ~SOV_MLDSA_MASK_ALL) != 0u) {
    return SOV_MLDSA_POLICY_INVALID;
  }
  if ((policy->minimum_parameter_set >= SOV_MLDSA_SET_65 &&
       (policy->permitted_parameter_sets & SOV_MLDSA_MASK_44) != 0u) ||
      (policy->minimum_parameter_set == SOV_MLDSA_SET_87 &&
       (policy->permitted_parameter_sets & SOV_MLDSA_MASK_65) != 0u)) {
    return SOV_MLDSA_POLICY_INVALID;
  }
  for (i = 0u; i < 3u; i++) {
    unsigned int candidate = preference[i];
    unsigned int bit = sov_mask_for_set(candidate);
    if (candidate < policy->minimum_parameter_set ||
        (policy->permitted_parameter_sets & bit) == 0u) continue;
    if ((policy->available_parameter_sets & bit) != 0u) {
      selection->parameter_set = candidate;
      selection->used_fallback = higher_permitted_unavailable;
      return SOV_MLDSA_POLICY_OK;
    }
    higher_permitted_unavailable = 1u;
  }
  return SOV_MLDSA_POLICY_NO_IMPLEMENTATION;
}
