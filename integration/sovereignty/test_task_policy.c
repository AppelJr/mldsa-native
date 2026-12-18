/*
 * Copyright (c) The Sovereignty integration authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */
#include <stdio.h>
#include "task_policy.h"
static int failures = 0;
static void check(int condition, const char *name)
{
  if (!condition) { fprintf(stderr, "FAIL: %s\n", name); failures++; }
}
static sov_mldsa_task_policy policy(unsigned int minimum,
                                    unsigned int permitted,
                                    unsigned int available)
{
  sov_mldsa_task_policy value;
  value.task_id = "unit-test/signing";
  value.policy_version = "test-policy/1";
  value.authorization_ref = "test-authorization/1";
  value.minimum_parameter_set = minimum;
  value.permitted_parameter_sets = permitted;
  value.available_parameter_sets = available;
  return value;
}
int main(void)
{
  sov_mldsa_task_policy p;
  sov_mldsa_selection selected;
  sov_mldsa_policy_status status;
  p = policy(87u, SOV_MLDSA_MASK_87, SOV_MLDSA_MASK_ALL);
  status = sov_mldsa_select_parameter_set(&p, &selected);
  check(status == SOV_MLDSA_POLICY_OK && selected.parameter_set == 87u &&
        selected.used_fallback == 0u, "87 primary");
  p = policy(65u, SOV_MLDSA_MASK_87 | SOV_MLDSA_MASK_65, SOV_MLDSA_MASK_65);
  status = sov_mldsa_select_parameter_set(&p, &selected);
  check(status == SOV_MLDSA_POLICY_OK && selected.parameter_set == 65u &&
        selected.used_fallback == 1u, "65 explicitly permitted fallback");
  p = policy(44u, SOV_MLDSA_MASK_ALL, SOV_MLDSA_MASK_44);
  status = sov_mldsa_select_parameter_set(&p, &selected);
  check(status == SOV_MLDSA_POLICY_OK && selected.parameter_set == 44u &&
        selected.used_fallback == 1u, "44 explicitly permitted fallback");
  p = policy(87u, SOV_MLDSA_MASK_87, SOV_MLDSA_MASK_65 | SOV_MLDSA_MASK_44);
  status = sov_mldsa_select_parameter_set(&p, &selected);
  check(status == SOV_MLDSA_POLICY_NO_IMPLEMENTATION &&
        selected.parameter_set == 0u, "87 minimum denies downgrade");
  p = policy(65u, SOV_MLDSA_MASK_65 | SOV_MLDSA_MASK_44, SOV_MLDSA_MASK_ALL);
  status = sov_mldsa_select_parameter_set(&p, &selected);
  check(status == SOV_MLDSA_POLICY_INVALID, "reject allowed set below minimum");
  p = policy(65u, SOV_MLDSA_MASK_65, SOV_MLDSA_MASK_ALL);
  p.authorization_ref = "";
  status = sov_mldsa_select_parameter_set(&p, &selected);
  check(status == SOV_MLDSA_POLICY_INVALID, "authorization reference mandatory");
  p = policy(44u, SOV_MLDSA_MASK_ALL, 0u);
  status = sov_mldsa_select_parameter_set(&p, &selected);
  check(status == SOV_MLDSA_POLICY_NO_IMPLEMENTATION, "fail closed if unavailable");
  if (failures != 0) {
    fprintf(stderr, "%d policy test(s) failed\n", failures);
    return 1;
  }
  puts("task policy tests: PASS");
  return 0;
}
