#!/usr/bin/env python3

# MIT License
#
# Copyright (C) 2025 Brad House
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice (including the next
# paragraph) shall be included in all copies or substantial portions of the
# Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

# Generates the UTS #46 IDNA mapping table (ares_idnamap.c) from the Unicode
# Character Database's IdnaMappingTable.txt.
#
# Requires the Unicode 15.1 or later format of the data file (earlier versions
# contain disallowed_STD3_* statuses which this parser intentionally rejects).
#
# Mappings are variable length (up to 18 codepoints in Unicode 17), so the
# mapped UTF-8 sequences are emitted into a shared byte pool referenced by
# offset/length from each table entry.  Duplicate mapping sequences share pool
# data.  Generation hard-errors if a mapping cannot be represented rather than
# silently truncating.
#
# The emitted table is wrapped in clang-format off/on markers so the repository
# clang-format CI treats the generated formatting as authoritative.

import os
import re
import string
import sys
import urllib.request

# The data file is only ever downloaded from the Unicode Consortium over TLS;
# the command line selects the Unicode version, never the host or path.
UNICODE_URL = "https://www.unicode.org/Public/{version}/idna/IdnaMappingTable.txt"
VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9]+)*")
LEGACY_URL_RE = re.compile(
    r"https://www\.unicode\.org/Public/([0-9]+(?:\.[0-9]+)*)/idna/IdnaMappingTable\.txt")

def is_hex(s: str) -> bool:
    return all(c in string.hexdigits for c in s)

def unicode_version(arg: str):
    """Return the normalized Unicode version an argument names, or None.

    Accepts a bare version ("17.0.0") or, for compatibility with earlier
    invocations, the full unicode.org IdnaMappingTable.txt URL of a version.
    The version is rebuilt from integers so nothing else from the argument
    reaches the URL."""
    if VERSION_RE.fullmatch(arg):
        version = arg
    else:
        m = LEGACY_URL_RE.fullmatch(arg)
        if m is None:
            return None
        version = m.group(1)
    return ".".join(str(int(part)) for part in version.split("."))

if len(sys.argv) != 6:
    print(f"Usage: {sys.argv[0]} unicode_version_or_file headers datatype varname out.c")
    print("  unicode_version_or_file is either a Unicode version such as 17.0.0, which")
    print(f"  downloads {UNICODE_URL.format(version='<version>')},")
    print("  or the path to a local copy of IdnaMappingTable.txt")
    print(f"Example: {sys.argv[0]} 17.0.0 ares_private.h,ares_idnamap.h ares_idnamap_data_t ares_idnamap_data ares_idnamap.c")
    sys.exit(1)

source = sys.argv[1]
headers = sys.argv[2].split(",")
datatype = sys.argv[3]
varname = sys.argv[4]
outfile = sys.argv[5]

version = unicode_version(source)
if version is not None:
    url = UNICODE_URL.format(version=version)
elif "://" in source:
    # Any other URL is refused rather than fetched
    print(f"Refusing URL {source}; give a Unicode version or a local file")
    sys.exit(1)
else:
    url = source

try:
    if version is not None:
        with urllib.request.urlopen(url) as response:
            data = response.read()
            contents = data.decode('utf-8')
    else:
        with open(url, encoding='utf-8') as f:
            contents = f.read()
except Exception as e:
    print(f"An unexpected error occurred: {e}")
    sys.exit(1)

codepoints = []

# Lines look like this:
# FA6E..FA6F    ; disallowed                 # NA   <reserved-FA6E>..<reserved-FA6F>
# FD40..FD4F    ; valid      ;      ; NV8    # 14.0 ARABIC LIGATURE RAHIMAHU ALLAAH..ARABIC LIGATURE RAHIMAHUM ALLAAH
# FD92          ; mapped     ; 0645 062C 062E #1.1  ARABIC LIGATURE MEEM WITH JEEM WITH KHAH INITIAL FORM
for line in contents.splitlines():
    # Strip comments
    line = line.split("#")[0].strip()
    if len(line) == 0:
        continue

    sects = [ s.strip() for s in line.split(";") ]
    if len(sects) < 2:
        print(f"invalid line format: {line}")
        sys.exit(1)

    code = sects[0].split("..")

    # Status handling, from UTS #46:
    #    * disallowed: Leave the code point unchanged in the string. Note: The
    #      Convert/Validate step below checks for disallowed characters, after
    #      mapping and normalization.
    #    * ignored: Remove the code point from the string. This is equivalent to
    #      mapping the code point to an empty string.
    #    * mapped: If Transitional_Processing (deprecated) and the code point is
    #      U+1E9E capital sharp s (ẞ), then replace the code point in the string
    #      by “ss”. Otherwise: Replace the code point in the string by the value
    #      for the mapping in Section 5, IDNA Mapping Table.
    #    * deviation: If Transitional_Processing (deprecated), replace the code
    #      point in the string by the value for the mapping in Section 5, IDNA
    #      Mapping Table. Otherwise, leave the code point unchanged in the
    #      string.
    #    * valid: Leave the code point unchanged in the string.
    status = sects[1].strip()
    if status not in [ "disallowed", "ignored", "mapped", "deviation", "valid" ]:
        print(f"unrecognized status {status} in line: {line}")
        sys.exit(1)

    mapping = []

    if len(sects) >= 3 and len(sects[2].strip()) > 0:
        mapping = sects[2].strip().split(" ")

    if len(code) > 2:
        print(f"Too many codes: {line}")
        sys.exit(1)

    # Code can be a range of codes
    int_code = []
    for entry in code:
        if not is_hex(entry):
            print(f"code {entry} not hex formatted: {line}")
            sys.exit(1)
        int_code.append(int(entry, 16))

    # A single code may map to multiple codepoints in its final representation
    int_mapping = []
    for entry in mapping:
        if not is_hex(entry):
            print(f"mapping {entry} not hex formatted: {line}")
            sys.exit(1)
        int_mapping.append(int(entry, 16))

    # IDNA2008 Status There are two values: NV8 and XV8. NV8 is only present if
    # the Status is valid but the character is excluded by IDNA2008 from all
    # domain names for all versions of Unicode. XV8 is present when the
    # character is excluded by IDNA2008 for the current version of Unicode.
    # These are not normative values.

    idna2008_status=""
    if status == "valid" and len(sects) == 4:
        idna2008_status = sects[3]

    if status == "valid" and idna2008_status in [ "NV8", "XV8" ]:
        status = "disallowed"

    # We are not supporting transitional processing.
    if status == "deviation":
        status = "valid"

    # Lets assume if its not in the output table its valid.
    if status == "valid":
        continue

    # Map status to a numeric value.  Must match ares_idnamap_status_t in
    # ares_idnamap.h.
    if status == "disallowed":
        status = 1
    elif status == "ignored":
        status = 2
    elif status == "mapped":
        status = 3

    if status == 3 and len(int_mapping) == 0:
        print(f"mapped status without mapping data: {line}")
        sys.exit(1)

    codepoints.append(
        {
            "code_min": int_code[0],
            "code_max": int_code[1] if len(code) > 1 else int_code[0],
            "status": status,
            "mapping":  int_mapping,
        }
    )

if len(codepoints) == 0:
    print("Invalid file format, no codepoints parsed")
    sys.exit(1)

# Make sure codepoints are sorted since we want this to be binary searchable
codepoints = sorted(codepoints, key=lambda d: d['code_min'])

# The runtime bsearch comparator requires each range to be well-formed and
# the ranges to be disjoint; overlapping input would otherwise silently
# survive the merge below and corrupt lookups.
for i, entry in enumerate(codepoints):
    if entry["code_min"] > entry["code_max"]:
        print(f"invalid range: {entry}")
        sys.exit(1)
    if entry["code_max"] > 0x10FFFF:
        print(f"range exceeds U+10FFFF: {entry}")
        sys.exit(1)
    if i > 0 and entry["code_min"] <= codepoints[i-1]["code_max"]:
        print(f"overlapping ranges: {codepoints[i-1]} and {entry}")
        sys.exit(1)

# Merge contiguous ranges that are the same
i = 1
while i < len(codepoints):
    if (codepoints[i]["code_min"] == codepoints[i-1]["code_max"]+1 and
        codepoints[i]["status"] == codepoints[i-1]["status"] and
        codepoints[i]["mapping"] == codepoints[i-1]["mapping"]):
        codepoints[i-1]["code_max"] = codepoints[i]["code_max"]
        del codepoints[i]
    else:
        i+=1

# UTS #46 performs validation AFTER mapping, so a non-ASCII codepoint whose
# mapping target is itself disallowed (possible both because we reinterpret
# the non-normative NV8/XV8 IDNA2008 exclusions as disallowed, e.g. U+2152
# VULGAR FRACTION ONE TENTH -> '1/10' with U+2044 FRACTION SLASH, and because
# fullwidth/compatibility characters map to non-LDH ASCII such as U+FF3C -> '\',
# U+FF0F -> '/', U+00A0 -> ' ') must be rejected.  Resolve that at generation
# time by flipping such non-ASCII entries to disallowed so the runtime mapper
# never needs a second validation pass.  UTS #46 label separators (U+3002,
# U+FF0E, U+FF61 -> '.') remain mapped because U+002E '.' is valid.  Literal
# ASCII inputs bypass the table at runtime (preserving DNS names such as
# _dmarc), so ASCII entries themselves are left untouched.
def find_status(cp):
    for entry in codepoints:
        if entry["code_min"] <= cp <= entry["code_max"]:
            return entry["status"]
    return 0  # valid

# Iterate to a fixpoint: a flip can in principle make another entry's
# mapping target disallowed, and a single pass over a list it mutates would
# be order-dependent.  (No current Unicode version needs a second pass since
# mapping targets are never themselves mapped, but this keeps the result
# well-defined regardless of input.)
changed = True
while changed:
    changed = False
    for entry in codepoints:
        if entry["status"] != 3 or entry["code_min"] < 0x80:
            continue
        for cp in entry["mapping"]:
            if find_status(cp) == 1:
                entry["status"] = 1
                entry["mapping"] = []
                changed = True
                break

# Every remaining mapping target must itself be in final form: not mapped or
# ignored (the runtime applies mappings in a single pass) and not uppercase
# ASCII (the runtime lowercases ASCII it passes through, but mapped output is
# emitted verbatim).  No Unicode version to date violates this; hard-error
# rather than silently emit a non-canonical table if a future one does.
for entry in codepoints:
    if entry["status"] != 3:
        continue
    for cp in entry["mapping"]:
        if (cp >= 0x80 and find_status(cp) in (2, 3)) or 0x41 <= cp <= 0x5A:
            print(f"mapping target U+{cp:04X} of {entry} is not in final form")
            sys.exit(1)

# Re-merge ranges that have become identical after the disallowed flip
i = 1
while i < len(codepoints):
    if (codepoints[i]["code_min"] == codepoints[i-1]["code_max"]+1 and
        codepoints[i]["status"] == codepoints[i-1]["status"] and
        codepoints[i]["mapping"] == codepoints[i-1]["mapping"]):
        codepoints[i-1]["code_max"] = codepoints[i]["code_max"]
        del codepoints[i]
    else:
        i+=1

# Build the UTF-8 mapping pool.  Each mapped entry stores an offset/length
# into this shared pool.  Identical mapping sequences share pool bytes.
pool = bytearray()
pool_index = {}
for entry in codepoints:
    utf8 = "".join(chr(cp) for cp in entry["mapping"]).encode("utf-8")
    if len(utf8) == 0:
        entry["map_offset"] = 0
        entry["map_len"] = 0
        continue
    if len(utf8) > 255:
        print(f"mapping exceeds 255 UTF-8 bytes, format cannot represent it: {entry}")
        sys.exit(1)
    if utf8 in pool_index:
        offset = pool_index[utf8]
    else:
        offset = len(pool)
        pool_index[utf8] = offset
        pool.extend(utf8)
    entry["map_offset"] = offset
    entry["map_len"] = len(utf8)

if len(pool) > 0xFFFFFFFF:
    print("pool exceeds unsigned int range")
    sys.exit(1)

with open(outfile, 'w') as file:
    file.write("/* clang-format off */\n")
    # The tag strings are split so the REUSE scanner sees only the emitted
    # file's tags, not phantom (and malformed) ones in this script's source.
    file.write("/* SPDX-FileCopyright" "Text: (C) The c-ares project and its contributors\n")
    file.write(" * SPDX-FileCopyright" "Text: (C) Unicode, Inc.\n")
    file.write(" * SPDX-License" "-Identifier: MIT AND Unicode-3.0\n")
    file.write(" *\n")
    file.write(" * Table data derived from the Unicode(R) Character Database,\n")
    file.write(" * (C) Unicode, Inc., licensed under the UNICODE LICENSE V3\n")
    file.write(" * (https://www.unicode.org/license.txt).\n")
    file.write(" *\n")
    file.write(f" * Generated via {os.path.basename(sys.argv[0])} with:\n")
    file.write(f" *   url:      {url}\n")
    file.write(f" *   headers:  {','.join(headers)}\n")
    file.write(f" *   datatype: {datatype}\n")
    file.write(f" *   varname:  {varname}\n")
    file.write(f" *   outfile:  {outfile}\n")
    file.write(" * DO NOT EDIT MANUALLY.\n")
    file.write(" */\n")
    for header in headers:
        file.write(f'#include "{header}"\n')
    file.write("\n")

    file.write(f"const unsigned char {varname}_pool[] = {{\n")
    for i in range(0, len(pool), 12):
        chunk = ", ".join("0x%02x" % b for b in pool[i:i+12])
        file.write(f"  {chunk},\n")
    file.write("};\n\n")

    file.write(f"const size_t {varname}_pool_len =\n")
    file.write(f"  sizeof({varname}_pool) / sizeof(*{varname}_pool);\n\n")

    file.write(f"const {datatype} {varname}[] = {{\n")
    for entry in codepoints:
        file.write("  { %10s, %10s, %d, %3d, %5d },\n" % (
                hex(entry["code_min"]),
                hex(entry["code_max"]),
                entry["status"],
                entry["map_len"],
                entry["map_offset"]
            )
        )
    file.write("};\n\n")

    file.write(f"const size_t {varname}_len =\n")
    file.write(f"  sizeof({varname}) / sizeof(*{varname});\n")
    file.write("/* clang-format on */\n")

print(f"wrote {outfile}: {len(codepoints)} entries, {len(pool)} pool bytes")
sys.exit(0)
