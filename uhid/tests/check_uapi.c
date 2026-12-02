/* SPDX-License-Identifier: LGPL-3.0-only */
/* The Python wire layout must match the target kernel's public packed ABI. */
#include <stddef.h>
#include <linux/uhid.h>

_Static_assert(sizeof(struct uhid_event) == 4380, "UHID event ABI changed");
_Static_assert(offsetof(struct uhid_event, u.create2.rd_data) == 280, "descriptor offset");
_Static_assert(offsetof(struct uhid_event, u.create2.uniq) == 196, "unique ID offset");
_Static_assert(offsetof(struct uhid_event, u.create2.rd_size) == 260, "size offset");
_Static_assert(offsetof(struct uhid_event, u.output.size) == 4100, "output size offset");
_Static_assert(offsetof(struct uhid_event, u.output.rtype) == 4102, "report type offset");
_Static_assert(UHID_CREATE2 == 11 && UHID_INPUT2 == 12, "event numbers");
_Static_assert(UHID_OUTPUT_REPORT == 1, "output report number");

int main(void) { return 0; }
