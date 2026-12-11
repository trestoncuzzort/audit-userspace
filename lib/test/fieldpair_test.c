/* fieldpair_test.c -- test the value checks of audit_rule_fieldpair_data */
/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Build the library code into this program so that the kernel feature
 * bitmap, a static variable there, can be set here. The sessionid field is
 * refused before its value is looked at unless the kernel reports support
 * for it, and asking the kernel needs privileges and an audit subsystem.
 */
#include "../libaudit.c"

static int failures;

/*
 * Stand in for the permission table lookup in lookup_table.c. Its symbol is
 * hidden in libaudit, so the copy of libaudit.c above cannot link to it, and
 * only the "perm" field, which these tests do not use, calls it.
 * Input variables: perm is the permission bit, unused.
 * Return codes: always NULL, no syscall list.
 */
const char *
audit_perm_to_name(int perm)
{
	(void)perm;
	return NULL;
}

/*
 * Run audit_rule_fieldpair_data on a copy of one "name op value" string.
 * Input variables: pair is the text, flags is the rule list, value receives
 * the stored value and field_count the number of fields after the call.
 * Return codes: what audit_rule_fieldpair_data returned.
 */
static int
run_pair(const char *pair, int flags, unsigned int *value, int *field_count)
{
	char buf[64];
	int rc;
	struct audit_rule_data *rule = audit_rule_create_data();

	if (rule == NULL) {
		fprintf(stderr, "out of memory\n");
		exit(2);
	}
	snprintf(buf, sizeof(buf), "%s", pair);
	rc = audit_rule_fieldpair_data(&rule, buf, flags);
	*value = rule->values[0];
	*field_count = rule->field_count;
	free(rule);
	return rc;
}

/*
 * Check that a value is refused with the given error and no field is added.
 * Input variables: pair is the text, flags the rule list, want the error.
 * Return codes: none, a mismatch is counted in failures.
 */
static void
expect_error(const char *pair, int flags, int want)
{
	unsigned int value;
	int count;
	int rc = run_pair(pair, flags, &value, &count);

	if (rc != want || count != 0) {
		printf("FAIL %s: returned %d with %d field(s), want %d "
			"with none\n", pair, rc, count, want);
		failures++;
	}
}

/*
 * Check that a value is accepted and stored as given.
 * Input variables: pair is the text, flags the rule list, want the value.
 * Return codes: none, a mismatch is counted in failures.
 */
static void
expect_value(const char *pair, int flags, unsigned int want)
{
	unsigned int value;
	int count;
	int rc = run_pair(pair, flags, &value, &count);

	if (rc != 0 || count != 1 || value != want) {
		printf("FAIL %s: returned %d, %d field(s), value %u, "
			"want 0, 1 field, value %u\n", pair, rc, count,
			value, want);
		failures++;
	}
}

int main(void)
{
	/* Address family: a number, as in /usr/include/bits/socket.h */
	expect_value("saddr_fam=2", AUDIT_FILTER_EXIT, 2);
	expect_value("saddr_fam=10", AUDIT_FILTER_EXIT, 10);
	expect_value("saddr_fam!=0", AUDIT_FILTER_EXIT, 0);
	expect_error("saddr_fam=inet", AUDIT_FILTER_EXIT, -EAU_FIELDVALNUM);
	expect_error("saddr_fam=AF_INET", AUDIT_FILTER_EXIT, -EAU_FIELDVALNUM);
	expect_error("saddr_fam=-1", AUDIT_FILTER_EXIT, -EAU_FIELDVALNUM);
	expect_error("saddr_fam=65535", AUDIT_FILTER_EXIT, -EAU_FIELDVALTOOBIG);

	/* Session ID with a kernel that can filter on it */
	features_bitmap = AUDIT_FEATURE_BITMAP_SESSIONID_FILTER;
	expect_value("sessionid=12", AUDIT_FILTER_EXIT, 12);
	expect_value("sessionid!=0", AUDIT_FILTER_EXIT, 0);
	expect_value("sessionid=-1", AUDIT_FILTER_EXIT, 4294967295U);
	expect_value("sessionid=unset", AUDIT_FILTER_EXIT, 4294967295U);
	expect_error("sessionid=abc", AUDIT_FILTER_EXIT, -EAU_FIELDVALNUM);
	expect_error("sessionid=unknown", AUDIT_FILTER_EXIT, -EAU_FIELDVALNUM);
	expect_error("sessionid=-x", AUDIT_FILTER_EXIT, -EAU_FIELDVALNUM);
	expect_error("sessionid=1", AUDIT_FILTER_TASK, -EAU_FIELDNOFILTER);

	/* Session ID with a kernel that cannot filter on it */
	features_bitmap = 0;
	expect_error("sessionid=12", AUDIT_FILTER_EXIT, -EAU_FIELDNOSUPPORT);

	if (failures)
		return 1;
	printf("fieldpair_test: all checks passed\n");
	return 0;
}
