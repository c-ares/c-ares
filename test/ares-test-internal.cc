/* MIT License
 *
 * Copyright (c) The c-ares project and its contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * SPDX-License-Identifier: MIT
 */
#include "ares-test.h"
#include "dns-proto.h"

#include <algorithm>
#include <climits>
#include <clocale>
#include <cstdint>
#include <functional>
#include <stdio.h>
#include <vector>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#if !defined(_WIN32) && defined(HAVE_UNISTD_H)
#include <sys/wait.h>
#endif
#include <fcntl.h>
#ifdef HAVE_SYS_IOCTL_H
#  include <sys/ioctl.h>
#endif
#ifndef _WIN32
#  include <sys/resource.h>
#endif
#ifdef HAVE_POLL_H
#  include <poll.h>
#endif
#ifdef __linux__
#  include <sys/select.h>
#endif
extern "C" {
// Remove command-line defines of package variables for the test project...
#undef PACKAGE_NAME
#undef PACKAGE_BUGREPORT
#undef PACKAGE_STRING
#undef PACKAGE_TARNAME
// ... so we can include the library's config without symbol redefinitions.
#include "ares_private.h"
#include "ares_inet_net_pton.h"
#include "ares_data.h"
#include "ares_punycode.h"
#include "str/ares_idnamap.h"
#include "dsa/ares_htable.h"
#include "event/ares_event.h"

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif
#ifdef HAVE_SYS_UIO_H
#  include <sys/uio.h>
#endif
}

#if defined(__linux__) && defined(HAVE_GETRANDOM) &&         \
  !defined(HAVE_ARC4RANDOM_BUF) && defined(HAVE_UNISTD_H) && \
  defined(__has_include)
#  if __has_include("linux/filter.h") && __has_include("linux/seccomp.h") && \
    __has_include(<sys/prctl.h>) && __has_include(<sys/syscall.h>)
#    include <linux/filter.h>
#    include <linux/seccomp.h>
#    include <sys/prctl.h>
#    include <sys/syscall.h>
#    define CARES_TEST_HAVE_SECCOMP_HEADERS 1
#  endif
#endif

#include <string>
#include <vector>

namespace ares {
namespace test {

#ifndef CARES_SYMBOL_HIDING
TEST_F(LibraryTest, StringLength) {
  const char data[] = "test\0test";
  size_t n = sizeof data;
  for(size_t i = 0; i < n; ++i) {
    EXPECT_EQ(ares_strlen(&data[i]), ares_strnlen(&data[i], n - i));
  }
}

TEST_F(LibraryTest, AppendAddrinfoNodeTail)
{
  struct ares_addrinfo_node *head = NULL;
  struct ares_addrinfo_node *tail = NULL;
  struct ares_addrinfo_node *added[5];
  struct ares_addrinfo_node *node;
  size_t                     i;

  for (i = 0; i < 5; i++) {
    added[i] = ares_append_addrinfo_node(&head, &tail);
    ASSERT_NE(nullptr, added[i]);
    EXPECT_EQ(added[i], tail);
  }

  /* The list holds the nodes in the order they were appended, and ends at
   * the tail. */
  i = 0;
  for (node = head; node != NULL; node = node->ai_next) {
    ASSERT_LT(i, (size_t)5);
    EXPECT_EQ(added[i], node);
    i++;
  }
  EXPECT_EQ((size_t)5, i);
  EXPECT_EQ(nullptr, tail->ai_next);

  ares_freeaddrinfo_nodes(head);
}

TEST_F(LibraryTest, AppendAddrinfoCnameTail)
{
  struct ares_addrinfo_cname *head = NULL;
  struct ares_addrinfo_cname *tail = NULL;
  struct ares_addrinfo_cname *added[5];
  struct ares_addrinfo_cname *cname;
  size_t                      i;

  for (i = 0; i < 5; i++) {
    added[i] = ares_append_addrinfo_cname(&head, &tail);
    ASSERT_NE(nullptr, added[i]);
    EXPECT_EQ(added[i], tail);
  }

  /* The list holds the entries in the order they were appended, and ends at
   * the tail. */
  i = 0;
  for (cname = head; cname != NULL; cname = cname->next) {
    ASSERT_LT(i, (size_t)5);
    EXPECT_EQ(added[i], cname);
    i++;
  }
  EXPECT_EQ((size_t)5, i);
  EXPECT_EQ(nullptr, tail->next);

  ares_freeaddrinfo_cnames(head);
}

TEST_F(LibraryTest, StringLengthNullPointer) {
  EXPECT_EQ(ares_strlen(NULL), 0);
  EXPECT_EQ(ares_strnlen(NULL, 0), 0);
  EXPECT_EQ(ares_strnlen(NULL, 1), 0);
  EXPECT_EQ(ares_strnlen(NULL, 42), 0);
}

TEST_F(LibraryTest, StringLengthWithoutNullTerminator) {
  std::string data = "test";
  for(size_t i = 0; i < data.length(); ++i) {
    EXPECT_EQ(ares_strnlen(data.c_str(), i), i);
  }
}

TEST_F(LibraryTest, StrParseUint) {
  unsigned int v = 42;

  EXPECT_TRUE(ares_str_parse_uint("0", 128, &v));
  EXPECT_EQ(0u, v);
  EXPECT_TRUE(ares_str_parse_uint("128", 128, &v));
  EXPECT_EQ(128u, v);

  // Exactly UINT_MAX is accepted (the interesting boundary: on a 32-bit
  // unsigned long it parses to ULONG_MAX without ERANGE).
  EXPECT_TRUE(ares_str_parse_uint("4294967295", UINT_MAX, &v));
  EXPECT_EQ(UINT_MAX, v);

  // max == 0 permits only "0".
  EXPECT_TRUE(ares_str_parse_uint("0", 0, &v));
  EXPECT_EQ(0u, v);

  // Failure leaves *out untouched.
  v = 42;
  EXPECT_FALSE(ares_str_parse_uint("1", 0, &v));
  EXPECT_EQ(42u, v);
  EXPECT_FALSE(ares_str_parse_uint("129", 128, &v));
  EXPECT_EQ(42u, v);
  // Port-sized maximum, as used by adig's -p and +bufsize options.
  EXPECT_TRUE(ares_str_parse_uint("65535", 65535, &v));
  EXPECT_EQ(65535u, v);
  v = 42;
  EXPECT_FALSE(ares_str_parse_uint("65536", 65535, &v));
  EXPECT_EQ(42u, v);

  EXPECT_FALSE(ares_str_parse_uint("4294967296", UINT_MAX, &v)); // over on LP64
  EXPECT_FALSE(ares_str_parse_uint("12x", UINT_MAX, &v));        // trailing
  EXPECT_FALSE(ares_str_parse_uint("0x10", UINT_MAX, &v));       // trailing hex
  EXPECT_FALSE(ares_str_parse_uint(" 5", UINT_MAX, &v));         // leading space
  EXPECT_FALSE(ares_str_parse_uint("+5", UINT_MAX, &v));         // leading sign
  EXPECT_FALSE(ares_str_parse_uint("-1", UINT_MAX, &v));         // sign wrap
  EXPECT_FALSE(ares_str_parse_uint("", UINT_MAX, &v));
  EXPECT_FALSE(ares_str_parse_uint(NULL, UINT_MAX, &v));
}

// DNS names are case-insensitive over ASCII only, whatever the process locale
// says (RFC 4343, section 3).
static void CheckAsciiCaseFold()
{
  for (char c = 'A'; c <= 'Z'; c++) {
    char upper[2] = { c, 0 };
    char lower[2] = { (char)(c + ('a' - 'A')), 0 };
    EXPECT_EQ(0, ares_strcasecmp(upper, lower)) << upper;
    EXPECT_EQ(0, ares_strcasecmp(lower, upper)) << upper;
    EXPECT_EQ(0, ares_strncasecmp(upper, lower, 1)) << upper;
    EXPECT_TRUE(ares_strcaseeq(upper, lower)) << upper;
  }
  EXPECT_TRUE(ares_strcaseeq("WIKI.ORG", "wiki.org"));
  EXPECT_TRUE(ares_strcaseeq("wiki.org", "WIKI.ORG"));
  EXPECT_TRUE(ares_strcaseeq_max("WIKI.ORG", "wiki.xyz", 5));
  EXPECT_EQ(0, ares_strncasecmp("WIKI.ORG", "wiki.xyz", 5));
  EXPECT_EQ(0, ares_strncasecmp("wiki", "WIKI", 10));
  EXPECT_FALSE(ares_strcaseeq("wiki.org", "wikj.org"));
  EXPECT_LT(ares_strcasecmp("a", "B"), 0);
  EXPECT_GT(ares_strcasecmp("B", "a"), 0);

  // Only A-Z fold.  RFC 4343 notes that 0xDD and 0xFD do NOT match, although
  // ISO-8859-1 treats them as a letter pair.
  EXPECT_FALSE(ares_strcaseeq("\xDD", "\xFD"));
  EXPECT_NE(0, ares_strcasecmp("\xDD", "\xFD"));
  EXPECT_NE(0, ares_strncasecmp("\xDD", "\xFD", 1));
}

TEST_F(LibraryTest, StrTrim)
{
  static const struct {
    const char *in;
    const char *ltrim;
    const char *rtrim;
    const char *trim;
  } tests[] = {
    { "",            "",         "",        ""    },
    { " \t\r\n\v\f", "",         "",        ""    },
    { "a b",         "a b",      "a b",     "a b" },
    { " \t a b",     "a b",      " \t a b", "a b" },
    { "a b \r\n",    "a b \r\n", "a b",     "a b" },
    { "  a b  ",     "a b  ",    "  a b",   "a b" }
  };

  // Heap copies of the exact size, so that AddressSanitizer reports any access
  // past either end.
  for (const auto &t : tests) {
    char *str = ares_strdup(t.in);
    ares_str_ltrim(str);
    EXPECT_STREQ(t.ltrim, str);
    ares_free(str);

    str = ares_strdup(t.in);
    ares_str_rtrim(str);
    EXPECT_STREQ(t.rtrim, str);
    ares_free(str);

    str = ares_strdup(t.in);
    ares_str_trim(str);
    EXPECT_STREQ(t.trim, str);
    ares_free(str);
  }
}

TEST_F(LibraryTest, StrCharacterChecks)
{
  EXPECT_FALSE(ares_str_isnum(NULL));
  EXPECT_FALSE(ares_str_isnum(""));
  EXPECT_TRUE(ares_str_isnum("0123456789"));
  EXPECT_FALSE(ares_str_isnum("12a"));
  EXPECT_FALSE(ares_str_isnum("a12"));

  EXPECT_FALSE(ares_str_isalnum(NULL));
  EXPECT_FALSE(ares_str_isalnum(""));
  EXPECT_TRUE(ares_str_isalnum("azAZ09"));
  EXPECT_FALSE(ares_str_isalnum("az-"));

  EXPECT_TRUE(ares_is_hostname("_a-b.example*"));
  EXPECT_FALSE(ares_is_hostname("a b"));
  EXPECT_FALSE(ares_is_hostname("example\x7F"));

  // Length delimited, there is no terminator to stop at
  const char printable[] = { 'a', ' ', '~' };
  const char control[]   = { 'a', ' ', '\x1F' };
  EXPECT_TRUE(ares_str_isprint(printable, sizeof(printable)));
  EXPECT_FALSE(ares_str_isprint(control, sizeof(control)));
  EXPECT_TRUE(ares_str_isprint(control, sizeof(control) - 1));
  EXPECT_TRUE(ares_str_isprint(NULL, 0));
  EXPECT_FALSE(ares_str_isprint(NULL, 1));
}

TEST_F(LibraryTest, StrXdigitVal)
{
  unsigned int val;
  unsigned int c;

  for (c = 0; c < 256; c++) {
    unsigned int expected;
    bool         is_xdigit = true;

    if (c >= '0' && c <= '9') {
      expected = c - '0';
    } else if (c >= 'a' && c <= 'f') {
      expected = c - 'a' + 10;
    } else if (c >= 'A' && c <= 'F') {
      expected = c - 'A' + 10;
    } else {
      expected  = 0xFFFF;
      is_xdigit = false;
    }

    val = 0xFFFF;
    EXPECT_EQ(is_xdigit ? ARES_TRUE : ARES_FALSE,
              ares_xdigit_val((unsigned char)c, &val))
      << "character " << c;
    /* val is left alone for a non hex digit */
    EXPECT_EQ(expected, val) << "character " << c;
  }

  EXPECT_FALSE(ares_xdigit_val('a', NULL));
}

TEST_F(LibraryTest, StrChr)
{
  const char str[]    = "a.b.c";
  char       mstr[]   = "a.b.c";
  const char empty[]  = "";
  char       mempty[] = "";

  /* Found, and the first of several */
  EXPECT_EQ(&str[0], ares_strchr(str, 'a'));
  EXPECT_EQ(&str[1], ares_strchr(str, '.'));
  EXPECT_EQ(&str[4], ares_strchr(str, 'c'));
  EXPECT_EQ(&mstr[0], ares_strchr_mut(mstr, 'a'));
  EXPECT_EQ(&mstr[1], ares_strchr_mut(mstr, '.'));
  EXPECT_EQ(&mstr[4], ares_strchr_mut(mstr, 'c'));

  /* The result can be written through */
  *ares_strchr_mut(mstr, '.') = '\0';
  EXPECT_STREQ("a", mstr);
  EXPECT_EQ(nullptr, ares_strchr_mut(mstr, 'b'));

  /* Not found, including in an empty string */
  EXPECT_EQ(nullptr, ares_strchr(str, 'x'));
  EXPECT_EQ(nullptr, ares_strchr(empty, 'x'));
  EXPECT_EQ(nullptr, ares_strchr_mut(mempty, 'x'));

  /* NULL string */
  EXPECT_EQ(nullptr, ares_strchr(NULL, 'a'));
  EXPECT_EQ(nullptr, ares_strchr_mut(NULL, 'a'));

  /* The terminator is never found */
  EXPECT_EQ(nullptr, ares_strchr(str, '\0'));
  EXPECT_EQ(nullptr, ares_strchr(empty, '\0'));
  EXPECT_EQ(nullptr, ares_strchr_mut(mstr, '\0'));
  EXPECT_EQ(nullptr, ares_strchr_mut(mempty, '\0'));

  /* High bit characters are found as themselves */
  const char hb[] = "x\xe6y";
  EXPECT_EQ(&hb[1], ares_strchr(hb, (char)0xe6));
}

TEST_F(LibraryTest, MemEqCaseInsensitive)
{
  const unsigned char upper[] = { 'A', 'Z', 0x00, 0xDD, 'X' };
  const unsigned char lower[] = { 'a', 'z', 0x00, 0xDD, 'y' };

  EXPECT_TRUE(ares_memeq_ci(upper, lower, 0));
  EXPECT_TRUE(ares_memeq_ci(upper, lower, sizeof(upper) - 1));
  EXPECT_FALSE(ares_memeq_ci(upper, lower, sizeof(upper)));
}

TEST_F(LibraryTest, StrLower)
{
  // Every byte value but the terminator, only A-Z may change
  char str[256];
  for (size_t i = 0; i < 255; i++) {
    str[i] = (char)(i + 1);
  }
  str[255] = 0;
  ares_str_lower(str);
  for (size_t i = 0; i < 255; i++) {
    unsigned char c        = (unsigned char)(i + 1);
    unsigned char expected = (c >= 'A' && c <= 'Z') ? (c | 0x20) : c;
    EXPECT_EQ(expected, (unsigned char)str[i]) << " for byte " << (int)c;
  }
  EXPECT_EQ(0, str[255]);
  ares_str_lower(NULL);
}

TEST_F(LibraryTest, StrCaseEndsWith)
{
  EXPECT_TRUE(ares_str_caseendswith("localhost", "localhost"));
  EXPECT_TRUE(ares_str_caseendswith("FOO.LOCALHOST.", ".localhost."));
  EXPECT_TRUE(ares_str_caseendswith("LOCALHOST.", "localhost."));
  EXPECT_TRUE(ares_str_caseendswith("anything", ""));
  EXPECT_TRUE(ares_str_caseendswith("anything", NULL));
  EXPECT_TRUE(ares_str_caseendswith("", ""));
  EXPECT_TRUE(ares_str_caseendswith(NULL, NULL));
  EXPECT_TRUE(ares_str_caseendswith(NULL, ""));
  EXPECT_TRUE(ares_str_caseendswith("", NULL));
  EXPECT_FALSE(ares_str_caseendswith("xlocalhost", ".localhost"));
  EXPECT_FALSE(ares_str_caseendswith("localhost..", ".localhost."));
  EXPECT_FALSE(ares_str_caseendswith("localhost", ".localhost."));
  EXPECT_FALSE(ares_str_caseendswith(NULL, "x"));
  EXPECT_FALSE(ares_str_caseendswith("", "x"));
  EXPECT_FALSE(ares_str_caseendswith("foo", "foobar"));
}

TEST_F(LibraryTest, StrCaseStripSuffix)
{
  char name[32];

  ares_strcpy(name, "host.Example.COM", sizeof(name));
  EXPECT_TRUE(ares_str_casestrip_suffix(name, ".example.com"));
  EXPECT_STREQ("host", name);

  ares_strcpy(name, "host.example.org", sizeof(name));
  EXPECT_FALSE(ares_str_casestrip_suffix(name, ".example.com"));
  EXPECT_STREQ("host.example.org", name);

  ares_strcpy(name, ".example.com", sizeof(name));
  EXPECT_TRUE(ares_str_casestrip_suffix(name, ".example.com"));
  EXPECT_STREQ("", name);

  ares_strcpy(name, "com", sizeof(name));
  EXPECT_FALSE(ares_str_casestrip_suffix(name, ".example.com"));
  EXPECT_FALSE(ares_str_casestrip_suffix(name, ""));
  EXPECT_FALSE(ares_str_casestrip_suffix(name, NULL));
  EXPECT_FALSE(ares_str_casestrip_suffix(NULL, ".com"));
  EXPECT_STREQ("com", name);
}

TEST_F(LibraryTest, StrAppend)
{
  char buf[8] = "fe80";

  EXPECT_TRUE(ares_str_append(buf, "%12", sizeof(buf)));
  EXPECT_STREQ("fe80%12", buf);
  /* Exactly full: one more byte does not fit, and buf is left alone */
  EXPECT_FALSE(ares_str_append(buf, "x", sizeof(buf)));
  EXPECT_STREQ("fe80%12", buf);
  EXPECT_TRUE(ares_str_append(buf, "", sizeof(buf)));
  EXPECT_TRUE(ares_str_append(buf, NULL, sizeof(buf)));
  EXPECT_FALSE(ares_str_append(NULL, "x", sizeof(buf)));
  EXPECT_FALSE(ares_str_append(buf, "x", 0));
}

// The process locale must not change how names compare (RFC 4343, section 3).
// glibc's Turkish and Azeri locales do not fold 'I' to 'i', and macOS folds
// the Latin-1 letters 0xC0-0xDE in every UTF-8 locale, so libc strcasecmp()
// gets both wrong.  Locales that are not installed are skipped.
TEST_F(LibraryTest, StrCaseFoldIgnoresLocale)
{
  static const char * const locales[] = {
    "en_US.UTF-8", "C.UTF-8",    "tr_TR.UTF-8", "tr_TR.utf8", "tr_TR",
    "az_AZ.UTF-8", "az_AZ.utf8", "az_AZ",       NULL
  };
  const char *current = setlocale(LC_CTYPE, NULL);
  std::string saved   = (current != NULL) ? current : "C";
  size_t      checked = 0;

  CheckAsciiCaseFold();

  for (size_t i = 0; locales[i] != NULL; i++) {
    if (setlocale(LC_CTYPE, locales[i]) == NULL) {
      continue;
    }
    SCOPED_TRACE(locales[i]);
    checked++;
    CheckAsciiCaseFold();
  }
  setlocale(LC_CTYPE, saved.c_str());

  if (checked == 0 && verbose) {
    std::cerr << "Skipping locale checks: none of the listed locales installed"
              << std::endl;
  }
}

void CheckPtoN4(int size, unsigned int value, const char *input) {
  struct in_addr a4;
  a4.s_addr = 0;
  uint32_t expected = htonl(value);
  EXPECT_EQ(size, ares_inet_net_pton(AF_INET, input, &a4, sizeof(a4)))
    << " for input " << input;
  EXPECT_EQ(expected, a4.s_addr) << " for input " << input;
}

TEST_F(LibraryTest, CountBitsU32)
{
  EXPECT_EQ(0, (int)ares_count_bits_u32(0));
  EXPECT_EQ(32, (int)ares_count_bits_u32(0xFFFFFFFFU));
  EXPECT_EQ(2, (int)ares_count_bits_u32(0x80000001U));
  EXPECT_EQ(20, (int)ares_count_bits_u32(0xFFFFF000U));
  EXPECT_EQ(1, (int)ares_count_bits_u32(0x00010000U));
  EXPECT_EQ(16, (int)ares_count_bits_u32(0xAAAA5555U));
}

TEST_F(LibraryTest, ParseSortlistMasks)
{
  struct apattern *sortlist = nullptr;
  size_t           nsort    = 0;
  size_t           i;

  static const struct {
    int           family;
    unsigned char mask;
  } expected[] = {
    { AF_INET,  20  }, /* 130.155.160.0/255.255.240.0 */
    { AF_INET,  8   }, /* 10.0.0.0/255.0.0.0          */
    { AF_INET,  32  }, /* 1.2.3.4/255.255.255.255     */
    { AF_INET,  0   }, /* 1.2.3.0/0.0.0.0             */
    { AF_INET,  25  }, /* 1.2.3.0/255.255.255.128     */
    { AF_INET,  26  }, /* 1.2.3.4/26                  */
    { AF_INET,  8   }, /* 10.1.1.1 (class A)          */
    { AF_INET,  16  }, /* 129.1.1.1 (class B)         */
    { AF_INET,  24  }, /* 192.1.1.1 (class C)         */
    { AF_INET,  24  }, /* 224.1.1.1 (class D)         */
    { AF_INET6, 126 }, /* 1234::5678/126              */
    { AF_INET6, 64  }, /* 5678::1234 (natural)        */
  };

  EXPECT_EQ(ARES_SUCCESS,
            ares_parse_sortlist(&sortlist, &nsort,
                                " 130.155.160.0/255.255.240.0 "
                                "10.0.0.0/255.0.0.0;1.2.3.4/255.255.255.255 "
                                "1.2.3.0/0.0.0.0 1.2.3.0/255.255.255.128 "
                                "1.2.3.4/26 10.1.1.1 129.1.1.1 ; 192.1.1.1 "
                                "224.1.1.1 1234::5678/126 5678::1234  "));
  ASSERT_NE(nullptr, sortlist);
  ASSERT_EQ(sizeof(expected) / sizeof(*expected), nsort);
  for (i = 0; i < nsort; i++) {
    SCOPED_TRACE(i);
    EXPECT_EQ(expected[i].family, sortlist[i].addr.family);
    EXPECT_EQ(expected[i].mask, sortlist[i].mask);
  }
  EXPECT_EQ(htonl(0x829BA000), sortlist[0].addr.addr.addr4.s_addr);

  /* Separators only is an empty sortlist, replacing the previous one */
  EXPECT_EQ(ARES_SUCCESS, ares_parse_sortlist(&sortlist, &nsort, " ; ;  "));
  EXPECT_EQ(nullptr, sortlist);
  EXPECT_EQ((size_t)0, nsort);

  EXPECT_EQ(ARES_SUCCESS, ares_parse_sortlist(&sortlist, &nsort, ""));
  EXPECT_EQ(nullptr, sortlist);
  EXPECT_EQ((size_t)0, nsort);

  /* Any bad entry rejects the whole list, even after good ones */
  static const char *bad[] = {
    "1.2.3.4/33", "1.2.3.4 xyzzy",  "1.2.3.4/255.255.x",
    "1.2.3.4/",   "1234::5678/129", "1.2.3.4/26 1.2.3.4/26*",
  };
  for (i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
    SCOPED_TRACE(bad[i]);
    EXPECT_EQ(ARES_SUCCESS, ares_parse_sortlist(&sortlist, &nsort, "1.2.3.4"));
    ASSERT_EQ((size_t)1, nsort);
    EXPECT_EQ(ARES_EBADSTR, ares_parse_sortlist(&sortlist, &nsort, bad[i]));
    EXPECT_EQ(nullptr, sortlist);
    EXPECT_EQ((size_t)0, nsort);
  }
}

TEST_F(LibraryTest, InetNetPtoN) {
  uint32_t expected;
  struct in_addr a4;
  struct in6_addr a6;
  CheckPtoN4(4 * 8, 0x01020304, "1.2.3.4");
  CheckPtoN4(4 * 8, 0x81010101, "129.1.1.1");
  CheckPtoN4(4 * 8, 0xC0010101, "192.1.1.1");
  CheckPtoN4(4 * 8, 0xE0010101, "224.1.1.1");
  CheckPtoN4(4 * 8, 0xE1010101, "225.1.1.1");
  CheckPtoN4(4, 0xE0000000, "224");
  CheckPtoN4(4 * 8, 0xFD000000, "253");
  CheckPtoN4(4 * 8, 0xF0010101, "240.1.1.1");
  CheckPtoN4(4 * 8, 0x02030405, "02.3.4.5");
  CheckPtoN4(3 * 8, 0x01020304, "1.2.3.4/24");
  CheckPtoN4(3 * 8, 0x01020300, "1.2.3/24");
  CheckPtoN4(2 * 8, 0xa0000000, "0xa");
  CheckPtoN4(0, 0x02030405, "2.3.4.5/000");
  CheckPtoN4(1 * 8, 0x01020000, "1.2/8");
  CheckPtoN4(2 * 8, 0x01020000, "0x0102/16");
  CheckPtoN4(4 * 8, 0x02030405, "02.3.4.5");

  // Partially specified
  // (ensures 4 octets are properly zeroed)
  a4.s_addr = 0xFFFFFFFF;
  ares_inet_net_pton(AF_INET, "10/8", &a4, sizeof(a4));
  EXPECT_EQ(htonl(0x0A000000), a4.s_addr);

  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "::", &a6, sizeof(a6)));
  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "::1", &a6, sizeof(a6)));
  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "1234:5678::", &a6, sizeof(a6)));
  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "12:34::ff", &a6, sizeof(a6)));
  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3.4", &a6, sizeof(a6)));
  EXPECT_EQ(23, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3.4/23", &a6, sizeof(a6)));
  EXPECT_EQ(3 * 8, ares_inet_net_pton(AF_INET6, "12:34::ff/24", &a6, sizeof(a6)));
  EXPECT_EQ(0, ares_inet_net_pton(AF_INET6, "12:34::ff/0", &a6, sizeof(a6)));
  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "12:34::ffff:0.2", &a6, sizeof(a6)));
  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "1234:1234:1234:1234:1234:1234:1234:1234", &a6, sizeof(a6)));
  EXPECT_EQ(2, ares_inet_net_pton(AF_INET6, "0::00:00:00/2", &a6, sizeof(a6)));

  // Various malformed versions
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, " ", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x ", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "x0", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0xXYZZY", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "xyzzy", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET+AF_INET6, "1.2.3.4", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "257.2.3.4", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "002.3.4.x", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "00.3.4.x", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "2.3.4.x", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "2.3.4.5.6", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "2.3.4.5.6/12", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "2.3.4:5", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "2.3.4.5/120", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "2.3.4.5/1x", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "2.3.4.5/x", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ff/240", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ff/02", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ff/2y", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ff/y", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ff/", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, ":x", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, ":", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, ": :1234", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "::12345", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "1234::2345:3456::0011", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "1234:1234:1234:1234:1234:1234:1234:1234:", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "1234:1234:1234:1234:1234:1234:1234:1234::", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "1234:1234:1234:1234:1234:1234:1234:1.2.3.4", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, ":1234:1234:1234:1234:1234:1234:1234:1234", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, ":1234:1234:1234:1234:1234:1234:1234:1234:", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "1234:1234:1234:1234:1234:1234:1234:1234:5678", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "1234:1234:1234:1234:1234:1234:1234:1234:5678:5678", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "1234:1234:1234:1234:1234:1234:1234:1234:5678:5678:5678", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ffff:257.2.3.4", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3.4.5.6", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3.4.5", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3.z", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3001.4", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3..4", &a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ffff:1.2.3.", &a6, sizeof(a6)));

  // Hex constants are allowed.
  EXPECT_EQ(4 * 8, ares_inet_net_pton(AF_INET, "0x01020304", &a4, sizeof(a4)));
  expected = htonl(0x01020304);
  EXPECT_EQ(expected, a4.s_addr);
  EXPECT_EQ(4 * 8, ares_inet_net_pton(AF_INET, "0x0a0b0c0d", &a4, sizeof(a4)));
  expected = htonl(0x0a0b0c0d);
  EXPECT_EQ(expected, a4.s_addr);
  EXPECT_EQ(4 * 8, ares_inet_net_pton(AF_INET, "0x0A0B0C0D", &a4, sizeof(a4)));
  expected = htonl(0x0a0b0c0d);
  EXPECT_EQ(expected, a4.s_addr);
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x0xyz", &a4, sizeof(a4)));
  EXPECT_EQ(4 * 8, ares_inet_net_pton(AF_INET, "0x1122334", &a4, sizeof(a4)));
  expected = htonl(0x11223340);
  EXPECT_EQ(expected, a4.s_addr);  // huh?

  // No room, no room.
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "1.2.3.4", &a4, sizeof(a4) - 1));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::ff", &a6, sizeof(a6) - 1));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x01020304", &a4, 2));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x01020304", &a4, 0));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x0a0b0c0d", &a4, 0));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x0xyz", &a4, 0));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x1122334", &a4, sizeof(a4) - 1));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "253", &a4, sizeof(a4) - 1));
}

// Hex digits of either case parse to the same value, and bytes with the high
// bit set are never taken as digits.
TEST_F(LibraryTest, InetNetPtoNDigitValues)
{
  unsigned char  a6[16];
  struct in_addr a4;

  EXPECT_EQ(16 * 8, ares_inet_net_pton(
                      AF_INET6, "aBcD:EF01:2345:6789:AbCd:eF01:9876:fEdC", a6,
                      sizeof(a6)));
  EXPECT_EQ("abcd:ef01:2345:6789:abcd:ef01:9876:fedc", AddressToString(a6, 16));
  EXPECT_EQ(16 * 8, ares_inet_net_pton(AF_INET6, "FFFF::fFfF", a6, sizeof(a6)));
  EXPECT_EQ("ffff:0000:0000:0000:0000:0000:0000:ffff", AddressToString(a6, 16));
  EXPECT_EQ(109, ares_inet_net_pton(AF_INET6, "1::/109", a6, sizeof(a6)));

  EXPECT_EQ(4 * 8, ares_inet_net_pton(AF_INET, "0xaBcDeF09", &a4, sizeof(a4)));
  EXPECT_EQ(htonl(0xabcdef09), a4.s_addr);
  EXPECT_EQ(4 * 8,
            ares_inet_net_pton(AF_INET, "198.51.100.79", &a4, sizeof(a4)));
  EXPECT_EQ(htonl(0xc633644f), a4.s_addr);
  EXPECT_EQ(19, ares_inet_net_pton(AF_INET, "198.51.96/19", &a4, sizeof(a4)));
  EXPECT_EQ(htonl(0xc6336000), a4.s_addr);

  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::\xe6", a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "12:34::/1\xb2", a6, sizeof(a6)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "0x12\xe6", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "1.2.3.\xb4", &a4, sizeof(a4)));
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "1.2.3.4/\xb2", &a4, sizeof(a4)));
}

// An IPv6 network with a prefix length only carries (bits+7)/8 bytes; the
// rest of the destination must be zeroed rather than left as it was.
TEST_F(LibraryTest, InetNetPtoNPrefixZeroFills) {
  unsigned char a6[16];

  memset(a6, 0x41, sizeof(a6));
  EXPECT_EQ(0, ares_inet_net_pton(AF_INET6, "::1/0", a6, sizeof(a6)));
  EXPECT_EQ("0000:0000:0000:0000:0000:0000:0000:0000",
            AddressToString(a6, 16));

  memset(a6, 0x41, sizeof(a6));
  EXPECT_EQ(64, ares_inet_net_pton(AF_INET6, "2001:db8:1:2:3:4:5:6/64", a6,
                                   sizeof(a6)));
  EXPECT_EQ("2001:0db8:0001:0002:0000:0000:0000:0000",
            AddressToString(a6, 16));
}

TEST_F(LibraryTest, FreeLongChain) {
  struct ares_addr_node *data = nullptr;
  for (int ii = 0; ii < 100000; ii++) {
    struct ares_addr_node *prev = (struct ares_addr_node*)ares_malloc_data(ARES_DATATYPE_ADDR_NODE);
    prev->next = data;
    data = prev;
  }

  ares_free_data(data);
}

TEST_F(LibraryTest, MallocDataFail) {
  EXPECT_EQ(nullptr, ares_malloc_data((ares_datatype)99));
  SetAllocSizeFail(sizeof(struct ares_data));
  EXPECT_EQ(nullptr, ares_malloc_data(ARES_DATATYPE_MX_REPLY));
}

static bool IsOnion(const char *name)
{
  ares_bool_t is_onion = ARES_TRUE;
  EXPECT_EQ(ARES_SUCCESS, ares_is_onion_domain(name, &is_onion));
  return is_onion == ARES_TRUE;
}

TEST(Misc, OnionDomain) {
  EXPECT_FALSE(IsOnion("onion.no"));
  EXPECT_FALSE(IsOnion(".onion.no"));
  EXPECT_TRUE(IsOnion(".onion"));
  EXPECT_TRUE(IsOnion(".onion."));
  EXPECT_TRUE(IsOnion("yes.onion"));
  EXPECT_TRUE(IsOnion("yes.onion."));
  EXPECT_TRUE(IsOnion("YES.ONION"));
  EXPECT_TRUE(IsOnion("YES.ONION."));
  EXPECT_FALSE(IsOnion("onion"));
  EXPECT_FALSE(IsOnion(""));
  EXPECT_FALSE(IsOnion(NULL));
}

// The query writer decodes escapes (RFC 1035 5.1), so the check must too
TEST(Misc, OnionDomainEscaped)
{
  EXPECT_TRUE(IsOnion("x.\\111nion"));
  EXPECT_TRUE(IsOnion("x.onio\\110"));
  EXPECT_TRUE(IsOnion("x.onio\\110."));
  EXPECT_TRUE(IsOnion("x.\\079NION"));
  EXPECT_TRUE(IsOnion("x.\\onion"));
  EXPECT_TRUE(IsOnion("x\\.y.\\111nion"));
  EXPECT_TRUE(IsOnion("\\120.onion"));
  /* Within "no", not "onion" */
  EXPECT_FALSE(IsOnion("x.\\111nion.no"));
  /* Bare "onion" is not within ".onion" */
  EXPECT_FALSE(IsOnion("\\111nion"));
  /* Label is "onio." */
  EXPECT_FALSE(IsOnion("x.onio\\."));
  /* Single label "x.onion", sent as is: not within ".onion" */
  EXPECT_FALSE(IsOnion("x\\.onion"));
  EXPECT_FALSE(IsOnion("x\\.onion."));
  EXPECT_FALSE(IsOnion("x.y\\.onion"));
  /* Names that can't be encoded never match (and are refused when written) */
  EXPECT_FALSE(IsOnion("x..\\111nion"));
  EXPECT_FALSE(IsOnion("x.\\111nio\\"));
  EXPECT_FALSE(IsOnion("x.\\999nion"));
  EXPECT_FALSE(IsOnion("x.\\11"));
}

TEST_F(LibraryTest, OnionDomainEscapedAllocFail)
{
  ares_bool_t is_onion = ARES_FALSE;
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_is_onion_domain("x.\\111nion", &is_onion));
  EXPECT_EQ(ARES_FALSE, is_onion);
  /* Names without escapes never allocate */
  SetAllocFail(1);
  EXPECT_EQ(ARES_SUCCESS, ares_is_onion_domain("x.onion", &is_onion));
  EXPECT_EQ(ARES_TRUE, is_onion);
  ClearFails();
}

TEST(Misc, DnsNameInTld)
{
  ares_bool_t match = ARES_FALSE;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_name_in_tld("Foo.Bar", "bar", ARES_FALSE, &match));
  EXPECT_EQ(ARES_TRUE, match);
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_name_in_tld("bar.", "BAR", ARES_FALSE, &match));
  EXPECT_EQ(ARES_FALSE, match);
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_name_in_tld("bar.", "BAR", ARES_TRUE, &match));
  EXPECT_EQ(ARES_TRUE, match);
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_name_in_tld("foo.barx", "bar", ARES_TRUE, &match));
  EXPECT_EQ(ARES_FALSE, match);
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_name_in_tld("foo.ba", "bar", ARES_TRUE, &match));
  EXPECT_EQ(ARES_FALSE, match);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_name_in_tld("", "bar", ARES_TRUE, &match));
  EXPECT_EQ(ARES_FALSE, match);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_name_in_tld(".", "bar", ARES_TRUE, &match));
  EXPECT_EQ(ARES_FALSE, match);
  /* Longer than any valid escaped name */
  std::string longname(1100, 'a');
  longname += ".bar";
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_name_in_tld(longname.c_str(), "bar", ARES_TRUE, &match));
  EXPECT_EQ(ARES_FALSE, match);
}

TEST_F(LibraryTest, DnsNameRestoreCase)
{
  struct {
    const char *name;
    const char *orig;
    const char *restored; /* NULL if nothing changes */
  } tests[] = {
    { "wWw.eXample.CoM",     "Www.Example.com",  "Www.Example.com"     },
    { "a.eXample.CoM",       "Www.Example.com",  "a.Example.com"       },
    { "eXample.CoM",         "Www.Example.com",  "Example.com"         },
    { "A.b.wWw.eXample.CoM", "Www.Example.com",  "A.b.Www.Example.com" },
    { "a.b.CoM",             "Www.Example.com",  "a.b.com"             },
    { "www.example.com",     "Www.Example.com",  "Www.Example.com"     },
    { "Www.Example.com",     "Www.Example.com",  "Www.Example.com"     },
    { "wWw.eXamp1e.CoM",     "Www.Example.com",  "wWw.eXamp1e.com"     },
    { "eXample.CoM.net",     "Example.com",      NULL                  },
    { "wWw.CoM.eXample",     "Www.Example.com",  NULL                  },
    /* Bytes that only differ in 0x20 but are not letters */
    { "a\\@.CoM",            "a`.com",           "a\\@.com"            },
    { "a\\224.CoM",          "a\\192.com",       "a\\224.com"          },
    /* A part of a label is not enough */
    { "noteXample.CoM",      "Example.com",      "noteXample.com"      },
    { "notCoM",              "com",              NULL                  },
    { "CoM",                 "notcom",           NULL                  },
    /* A '.' that belongs to the label.  In "\\\\" the backslash is escaped. */
    { "a\\.B.CoM",           "b.com",            "a\\.B.com"           },
    { "a\\.B.CoM",           "x.a\\.b.com",      "a\\.b.com"           },
    { "a\\\\.B.CoM",         "b.com",            "a\\\\.b.com"         },
    { "a\\\\\\.B.CoM",       "b.com",            "a\\\\\\.B.com"       },
    { "\\000\\255.CoM",      "\\000\\255.com",   "\\000\\255.com"      },
    /* Other spellings of the same labels */
    { "a.B.CoM.",            "b.com",            "a.b.com"             },
    { "a.B.CoM",             "b.com.",           "a.b.com"             },
    { "a.\\066.CoM",         "b.com",            "a.b.com"             },
    { "a.\\B.CoM",           "b.com",            "a.b.com"             },
    /* Names without labels */
    { "",                    "com",              NULL                  },
    { ".",                   "com",              NULL                  },
    { "CoM",                 "",                 NULL                  },
    { "",                    "",                 NULL                  },
    /* Not valid */
    { NULL,                  "a.com",            NULL                  },
    { "a..CoM",              "a.com",            NULL                  },
    { "a.CoM\\",             "a.com",            NULL                  }
  };

  for (const auto &t : tests) {
    ares_buf_t *orig = ares_buf_create();
    std::string desc =
      std::string(t.name == NULL ? "NULL" : t.name) + " " + t.orig;
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_name_to_wire(orig, ARES_DNS_NAME_CHARS_ANY, t.orig));
    /* The query name can be used again */
    for (size_t i = 0; i < 2; i++) {
      char *restored = NULL;
      EXPECT_EQ(ARES_SUCCESS,
                ares_dns_name_restore_case(t.name, orig, &restored))
        << desc;
      EXPECT_STREQ(t.restored, restored) << desc;
      ares_free(restored);
    }
    ares_buf_destroy(orig);
  }

  /* Every allocation can fail */
  ares_buf_t *orig = ares_buf_create();
  EXPECT_EQ(ARES_SUCCESS, ares_dns_name_to_wire(orig, ARES_DNS_NAME_CHARS_ANY,
                                                "Www.Example.com"));
  for (int i = 1; i <= 64; i++) {
    char         *restored = NULL;
    ares_status_t status;
    ClearFails();
    SetAllocFail(i);
    status = ares_dns_name_restore_case("a.eXample.CoM", orig, &restored);
    ClearFails();
    if (status == ARES_SUCCESS) {
      EXPECT_GT(i, 5);
      EXPECT_STREQ("a.Example.com", restored);
      ares_free(restored);
      break;
    }
    EXPECT_EQ(ARES_ENOMEM, status);
    EXPECT_EQ(nullptr, restored);
    EXPECT_LT(i, 64);
  }
  ares_buf_destroy(orig);
}

/* Fill in the data of a record: the given name in names, the other one in all
 * keys that can hold it but are not names */
static void SetRestoreCaseData(ares_dns_rr_t *rr, const char *name,
                               const char *other)
{
  size_t                   cnt = 0;
  const ares_dns_rr_key_t *keys =
    ares_dns_rr_get_keys(ares_dns_rr_get_type(rr), &cnt);
  for (size_t i = 0; i < cnt; i++) {
    switch (ares_dns_rr_key_datatype(keys[i])) {
      case ARES_DATATYPE_NAME:
        EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, keys[i], name));
        break;
      case ARES_DATATYPE_STR:
        EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, keys[i], other));
        break;
      case ARES_DATATYPE_BIN:
      case ARES_DATATYPE_BINP:
        EXPECT_EQ(ARES_SUCCESS,
                  ares_dns_rr_set_bin(rr, keys[i], (const unsigned char *)other,
                                      strlen(other)));
        break;
      default:
        break;
    }
  }
}

/* Check the data that SetRestoreCaseData() filled in.  Returns the number of
 * names. */
static size_t CheckRestoreCaseData(const ares_dns_rr_t *rr, const char *name,
                                   const char *other)
{
  size_t      cnt   = 0;
  size_t      names = 0;
  const char *type  = ares_dns_rec_type_tostr(ares_dns_rr_get_type(rr));
  const ares_dns_rr_key_t *keys =
    ares_dns_rr_get_keys(ares_dns_rr_get_type(rr), &cnt);
  for (size_t i = 0; i < cnt; i++) {
    const unsigned char *bin;
    size_t               len = 0;
    switch (ares_dns_rr_key_datatype(keys[i])) {
      case ARES_DATATYPE_NAME:
        EXPECT_STREQ(name, ares_dns_rr_get_str(rr, keys[i])) << type;
        names++;
        break;
      case ARES_DATATYPE_STR:
        EXPECT_STREQ(other, ares_dns_rr_get_str(rr, keys[i])) << type;
        break;
      case ARES_DATATYPE_BIN:
      case ARES_DATATYPE_BINP:
        bin = ares_dns_rr_get_bin(rr, keys[i], &len);
        EXPECT_EQ(std::string(other), std::string((const char *)bin, len))
          << type;
        break;
      default:
        break;
    }
  }
  return names;
}

TEST_F(LibraryTest, DnsRecordRestoreCase)
{
  const char        *sent = "wWw.eXample.CoM";
  const char        *orig = "Www.Example.com";
  const char        *data = "a.wWw.eXample.CoM"; /* in the record data */
  ares_dns_record_t *rec  = NULL;
  ares_dns_rr_t     *rr   = NULL;

  /* One record of each type */
  std::vector<ares_dns_rec_type_t> types;
  for (int i = 1; i <= 65535; i++) {
    ares_dns_rec_type_t type = (ares_dns_rec_type_t)i;
    if (ares_dns_rec_type_isvalid(type, ARES_FALSE)) {
      types.push_back(type);
    }
  }

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&rec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_add(
                            rec, sent, ARES_REC_TYPE_ANY, ARES_CLASS_IN));
  for (ares_dns_rec_type_t type : types) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&rr, rec, ARES_SECTION_ANSWER, sent, type,
                                     ARES_CLASS_IN, 100));
    SetRestoreCaseData(rr, data, data);
  }
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, rec, ARES_SECTION_AUTHORITY, "eXample.CoM",
                            ARES_REC_TYPE_NS, ARES_CLASS_IN, 100));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, rec, ARES_SECTION_ADDITIONAL,
                                   "ns.wWw.eXample.CoM", ARES_REC_TYPE_A,
                                   ARES_CLASS_IN, 100));

  /* Nothing happens without a valid name */
  const char *name  = NULL;
  const char *bad[] = { NULL, "", "www.example..com", "www.example.com\\" };
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_restore_case(NULL, orig));
  for (const char *t : bad) {
    EXPECT_EQ(ARES_SUCCESS, ares_dns_record_restore_case(rec, t));
  }
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_get(rec, 0, &name, NULL, NULL));
  EXPECT_STREQ(sent, name);
  for (size_t i = 0; i < types.size(); i++) {
    rr = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, i);
    EXPECT_STREQ(sent, ares_dns_rr_get_name(rr));
    CheckRestoreCaseData(rr, data, data);
  }

  /* It can be repeated after running out of memory */
  SetAllocFail(40);
  EXPECT_EQ(ARES_ENOMEM, ares_dns_record_restore_case(rec, orig));
  ClearFails();
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_restore_case(rec, orig));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_get(rec, 0, &name, NULL, NULL));
  EXPECT_STREQ(orig, name);
  /* In the record data, all names change except for those in RRSIG and NSEC */
  size_t names = 0;
  for (size_t i = 0; i < types.size(); i++) {
    rr = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, i);
    EXPECT_STREQ(orig, ares_dns_rr_get_name(rr));
    if (types[i] != ARES_REC_TYPE_RRSIG && types[i] != ARES_REC_TYPE_NSEC) {
      names += CheckRestoreCaseData(rr, "a.Www.Example.com", data);
    } else {
      CheckRestoreCaseData(rr, data, data);
    }
  }
  EXPECT_LE(11U, names);
  EXPECT_STREQ("Example.com", ares_dns_rr_get_name(ares_dns_record_rr_get(
                                rec, ARES_SECTION_AUTHORITY, 0)));
  EXPECT_STREQ("ns.Www.Example.com",
               ares_dns_rr_get_name(
                 ares_dns_record_rr_get(rec, ARES_SECTION_ADDITIONAL, 0)));

  ares_dns_record_destroy(rec);
}

TEST_F(LibraryTest, DnsNameValidateLdhHostname)
{
  struct {
    const char *name;
    ares_bool_t valid;
    size_t      labels;
  } cases[] = {
    { "x",                     ARES_TRUE,  1 },
    { "dot.example.com",       ARES_TRUE,  3 },
    { "Dot.Example.COM",       ARES_TRUE,  3 },
    { "a-b.example",           ARES_TRUE,  2 },
    { "xn--bcher-kva.example", ARES_TRUE,  2 },
    { "1.2.3.4",               ARES_TRUE,  4 },
    { "0a.9z",                 ARES_TRUE,  2 },
    { "dot.example.com.",      ARES_FALSE, 0 },
    { "",                      ARES_FALSE, 0 },
    { ".example",              ARES_FALSE, 0 },
    { ".",                     ARES_FALSE, 0 },
    { "a..b",                  ARES_FALSE, 0 },
    { "-a.example",            ARES_FALSE, 0 },
    { "a-.example",            ARES_FALSE, 0 },
    { "a.example-",            ARES_FALSE, 0 },
    { "a.-example",            ARES_FALSE, 0 },
    { "-",                     ARES_FALSE, 0 },
    { "a/b.example",           ARES_FALSE, 0 },
    { "*.example.com",         ARES_FALSE, 0 },
    { "_srv.example",          ARES_FALSE, 0 },
    { "a b.example",           ARES_FALSE, 0 },
    { "a:b",                   ARES_FALSE, 0 },
    { "caf\xc3\xa9.example",   ARES_FALSE, 0 },
    /* Escape sequences are rejected, even of LDH characters */
    { "a\\065.example",        ARES_FALSE, 0 },
    { "a\\-b.example",         ARES_FALSE, 0 },
    { "a\\.b.example",         ARES_FALSE, 0 },
    { "example\\",             ARES_FALSE, 0 }
  };

  size_t i;
  size_t labels;

  for (i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    labels = 99;
    EXPECT_EQ(cases[i].valid ? ARES_SUCCESS : ARES_EBADNAME,
              ares_dns_name_validate_ldh_hostname(cases[i].name, &labels))
      << cases[i].name;
    EXPECT_EQ(cases[i].labels, labels) << cases[i].name;
    EXPECT_EQ(cases[i].valid ? ARES_SUCCESS : ARES_EBADNAME,
              ares_dns_name_validate_ldh_hostname(cases[i].name, NULL))
      << cases[i].name;
  }

  /* Label length limit is 63, total length limit is 253 */
  std::string label63(63, 'a');
  std::string label64(64, 'a');
  std::string name253 =
    label63 + "." + label63 + "." + label63 + "." + std::string(61, 'b');
  std::string name254 = name253 + "b";
  EXPECT_EQ((size_t)253, name253.size());

  std::string ok[]  = { label63 + ".example", name253 };
  std::string bad[] = { label64 + ".example", "example." + label64, name254 };
  for (i = 0; i < sizeof(ok) / sizeof(*ok); i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_name_validate_ldh_hostname(ok[i].c_str(), &labels))
      << ok[i];
  }
  EXPECT_EQ((size_t)4, labels);
  for (i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
    labels = 99;
    EXPECT_EQ(ARES_EBADNAME,
              ares_dns_name_validate_ldh_hostname(bad[i].c_str(), &labels))
      << bad[i];
    EXPECT_EQ((size_t)0, labels);
  }

  /* The LDH rules don't apply to the general conversion the validator shares
   * with ares_dns_name_write() */
  const char *write_ok[] = { name254.c_str(), "_srv.example",   "*.example",
                             "a-.example",    "a\\065.example", "example." };
  for (i = 0; i < sizeof(write_ok) / sizeof(*write_ok); i++) {
    ares_buf_t *buf = ares_buf_create();
    ASSERT_NE(nullptr, buf);
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_name_write(buf, NULL, ARES_TRUE, write_ok[i]))
      << write_ok[i];
    ares_buf_destroy(buf);
  }

  labels = 99;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_name_validate_ldh_hostname(NULL, &labels));
  EXPECT_EQ((size_t)0, labels);

  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM,
            ares_dns_name_validate_ldh_hostname("dot.example", NULL));
  ClearFails();
}

TEST(Math, SizeTAddOverflow)
{
  size_t res = 42;

  EXPECT_EQ(ARES_FALSE, ares_size_t_add_overflow(1, 2, &res));
  EXPECT_EQ((size_t)3, res);

  EXPECT_EQ(ARES_FALSE, ares_size_t_add_overflow(0, 0, &res));
  EXPECT_EQ((size_t)0, res);

  EXPECT_EQ(ARES_FALSE, ares_size_t_add_overflow(SIZE_MAX, 0, &res));
  EXPECT_EQ(SIZE_MAX, res);

  EXPECT_EQ(ARES_FALSE, ares_size_t_add_overflow(SIZE_MAX - 1, 1, &res));
  EXPECT_EQ(SIZE_MAX, res);

  /* Overflow leaves *res untouched. */
  res = 42;
  EXPECT_EQ(ARES_TRUE, ares_size_t_add_overflow(SIZE_MAX, 1, &res));
  EXPECT_EQ((size_t)42, res);

  res = 7;
  EXPECT_EQ(ARES_TRUE, ares_size_t_add_overflow(SIZE_MAX - 1, 2, &res));
  EXPECT_EQ((size_t)7, res);

  /* ares_cat_domain() allocates nlen + dlen + 2.  SIZE_MAX/2 + SIZE_MAX/2
   * is SIZE_MAX - 1, and adding the two extra bytes wraps. */
  EXPECT_EQ(ARES_FALSE,
            ares_size_t_add_overflow(SIZE_MAX / 2, SIZE_MAX / 2, &res));
  EXPECT_EQ(SIZE_MAX - 1, res);
  EXPECT_EQ(ARES_TRUE, ares_size_t_add_overflow(res, 2, &res));
  EXPECT_EQ(SIZE_MAX - 1, res);
}

TEST_F(LibraryTest, CatDomain)
{
  const struct {
    const char *domain;
    const char *expected;
  } cases[] = {
    { "example.net",  "foo.example.net"  },
    { ".",            "foo."             },
    { "example.net.", "foo.example.net." }
  };

  for (const auto &test : cases) {
    ares_buf_t *buf = ares_buf_create();
    ASSERT_NE(nullptr, buf);
    ASSERT_EQ(ARES_SUCCESS, ares_cat_domain(buf, "foo", test.domain));
    char *s = ares_buf_finish_str(buf, nullptr);
    EXPECT_STREQ(test.expected, s);
    ares_free(s);
  }
}

TEST_F(LibraryTest, CatDomainAllocFail)
{
  const std::string name(100, 'a');
  const std::string domain(200, 'b');
  const std::string expected  = name + "." + domain;
  bool              succeeded = false;

  for (int ii = 1; ii <= 64; ii++) {
    ares_buf_t *buf = ares_buf_create();
    ASSERT_NE(nullptr, buf);
    ClearFails();
    SetAllocFail(ii);
    ares_status_t status = ares_cat_domain(buf, name.c_str(), domain.c_str());
    ClearFails();
    if (status == ARES_SUCCESS) {
      char *out = ares_buf_finish_str(buf, nullptr);
      EXPECT_STREQ(expected.c_str(), out);
      ares_free(out);
      succeeded = true;
      break;
    }
    EXPECT_EQ(ARES_ENOMEM, status) << "allocation " << ii;
    ares_buf_destroy(buf);
  }
  EXPECT_TRUE(succeeded);
}

TEST_F(LibraryTest, SearchNameListReuse)
{
  /* Exercise growth, a short suffix after a long one, the root suffix, and
   * bytes outside printable ASCII and UTF-8 on both output paths. */
  std::string    long_domain(120, 'b');
  ares_channel_t channel = {};
  ares_array_t  *names   = nullptr;
  channel.flags          = ARES_FLAG_NOALIASES;
  channel.ndots          = 1;
  for (const char *domain : { "a\200", long_domain.c_str(), ".", "z\377" }) {
    ASSERT_EQ(ARES_SUCCESS, ares_array_append_str(&channel.domains, domain));
  }

  ASSERT_EQ(ARES_SUCCESS, ares_search_name_list(&channel, "n\200", &names));
  ASSERT_EQ(5U, ares_array_len(names));
  EXPECT_STREQ("n\200.a\200", ares_array_at_str(names, 0));
  EXPECT_STREQ(("n\200." + long_domain).c_str(), ares_array_at_str(names, 1));
  EXPECT_STREQ("n\200.", ares_array_at_str(names, 2));
  EXPECT_STREQ("n\200.z\377", ares_array_at_str(names, 3));
  EXPECT_STREQ("n\200", ares_array_at_str(names, 4));
  EXPECT_EQ(nullptr, ares_array_at_str(names, 5));
  ares_array_destroy(names);
  ares_array_destroy(channel.domains);
}

TEST_F(LibraryTest, SearchNameListOrder)
{
  ares_channel_t channel = {};
  ASSERT_EQ(ARES_SUCCESS,
            ares_array_strsplit("first.example .", " ", &channel.domains));

  /* An escaped dot is label data, not a label separator or root indicator */
  EXPECT_EQ(size_t{ 1 }, ares_name_label_cnt("a\\.b"));
  EXPECT_EQ(size_t{ 1 }, ares_name_label_cnt("a\\."));
  EXPECT_EQ(size_t{ 2 }, ares_name_label_cnt("a\\\\.b"));
  EXPECT_EQ(size_t{ 2 }, ares_name_label_cnt("a\\\\."));
  EXPECT_EQ(size_t{ 2 }, ares_name_label_cnt("a\\.b.c"));

  struct {
    const char              *name;
    unsigned int             ndots;
    int                      flags;
    std::vector<std::string> expected;
  } cases[] = {
    { "www",         1, 0,                  { "www.first.example", "www.", "www" } },
    { "www",         0, 0,                  { "www", "www.first.example", "www." } },
    { "www.example",
     1,                 0,
     { "www.example", "www.example.first.example", "www.example." }                },
    { "www.",        1, 0,                  { "www." }                             },
    { "www",         1, ARES_FLAG_NOSEARCH, { "www" }                              },
  };

  for (const auto &tc : cases) {
    SCOPED_TRACE(tc.name);
    channel.flags       = ARES_FLAG_NOALIASES | tc.flags;
    channel.ndots       = tc.ndots;
    ares_array_t *names = nullptr;
    ASSERT_EQ(ARES_SUCCESS, ares_search_name_list(&channel, tc.name, &names));
    size_t count = ares_array_len(names);
    EXPECT_EQ(tc.expected.size(), count);
    for (size_t i = 0; i < count && i < tc.expected.size(); i++) {
      EXPECT_STREQ(tc.expected[i].c_str(), ares_array_at_str(names, i));
    }
    ares_array_destroy(names);
  }

  /* Escaped dots do not count toward ndots and an escaped trailing dot does
   * not make the name fully qualified. */
  struct {
    const char              *name;
    std::vector<std::string> expected;
  } escaped_cases[] = {
    { "a\\.b",   { "a\\.b.first.example", "a\\.b.", "a\\.b" }       },
    { "a\\.",    { "a\\..first.example", "a\\..", "a\\." }          },
    { "a\\\\.",  { "a\\\\." }                                       },
    { "a\\046b", { "a\\046b.first.example", "a\\046b.", "a\\046b" } },
  };

  for (const auto &tc : escaped_cases) {
    SCOPED_TRACE(tc.name);
    channel.flags       = ARES_FLAG_NOALIASES;
    channel.ndots       = 1;
    ares_array_t *names = nullptr;
    ASSERT_EQ(ARES_SUCCESS, ares_search_name_list(&channel, tc.name, &names));
    size_t count = ares_array_len(names);
    EXPECT_EQ(tc.expected.size(), count);
    for (size_t i = 0; i < count && i < tc.expected.size(); i++) {
      EXPECT_STREQ(tc.expected[i].c_str(), ares_array_at_str(names, i));
    }
    ares_array_destroy(names);
  }
  ares_array_destroy(channel.domains);
}

TEST_F(LibraryTest, SearchNameListAllocFail)
{
  ares_channel_t channel = {};
  ares_array_t  *sentinel =
    ares_array_create(sizeof(char *), ares_free_str_member);
  ASSERT_NE(nullptr, sentinel);
  channel.flags = ARES_FLAG_NOALIASES;

  /* Exercise partial lists with no domains as well as with domains (bare name
   * first and last, plus the single-entry path for an absolute name). */
  for (int with_domains : { 0, 1 }) {
    SCOPED_TRACE(with_domains);
    if (with_domains) {
      ASSERT_EQ(ARES_SUCCESS,
                ares_array_strsplit("first.example second.example", " ",
                                    &channel.domains));
    }
    for (unsigned int ndots : { 0U, 1U }) {
      channel.ndots = ndots;
      SCOPED_TRACE(ndots);
      for (const char *name : { "www", "www." }) {
        SCOPED_TRACE(name);
        bool succeeded = false;
        for (int ii = 1; ii <= 64; ii++) {
          ares_array_t *names = sentinel;
          ClearFails();
          SetAllocFail(ii);
          ares_status_t status = ares_search_name_list(&channel, name, &names);
          ClearFails();
          if (status == ARES_SUCCESS) {
            size_t expected_cnt = (!with_domains || ares_streq(name, "www."))
                                    ? size_t{ 1 }
                                    : size_t{ 3 };
            EXPECT_NE(nullptr, names);
            EXPECT_EQ(expected_cnt, ares_array_len(names));
            ares_array_destroy(names);
            succeeded = true;
            break;
          }
          EXPECT_EQ(ARES_ENOMEM, status) << "allocation " << ii;
          EXPECT_EQ(nullptr, names) << "allocation " << ii;
        }
        EXPECT_TRUE(succeeded);
      }
    }
    ares_array_destroy(channel.domains);
    channel.domains = nullptr;
  }
  ares_array_destroy(sentinel);
}

TEST_F(LibraryTest, SlistMisuse) {
  EXPECT_EQ(NULL, ares_slist_create(NULL, NULL, NULL));
  ares_slist_replace_destructor(NULL, NULL);
  EXPECT_EQ(NULL, ares_slist_insert(NULL, NULL));
  EXPECT_EQ(NULL, ares_slist_node_find(NULL, NULL));
  EXPECT_EQ(NULL, ares_slist_node_first(NULL));
  EXPECT_EQ(NULL, ares_slist_node_last(NULL));
  EXPECT_EQ(NULL, ares_slist_node_next(NULL));
  EXPECT_EQ(NULL, ares_slist_node_prev(NULL));
  EXPECT_EQ(NULL, ares_slist_node_val(NULL));
  EXPECT_EQ((size_t)0, ares_slist_len(NULL));
  EXPECT_EQ(NULL, ares_slist_node_parent(NULL));
  EXPECT_EQ(NULL, ares_slist_first_val(NULL));
  EXPECT_EQ(NULL, ares_slist_last_val(NULL));
  EXPECT_EQ(NULL, ares_slist_node_claim(NULL));
}

#if !defined(_WIN32) || _WIN32_WINNT >= 0x0600
TEST_F(LibraryTest, IfaceIPs) {
  ares_status_t      status;
  ares_iface_ips_t *ips = NULL;
  size_t             i;

  status = ares_iface_ips(&ips, ARES_IFACE_IP_DEFAULT, NULL);
  EXPECT_TRUE(status == ARES_SUCCESS || status == ARES_ENOTIMP);

  /* Not implemented, can't run tests */
  if (status == ARES_ENOTIMP)
    return;

  EXPECT_NE(nullptr, ips);

  for (i=0; i<ares_iface_ips_cnt(ips); i++) {
    const char *name = ares_iface_ips_get_name(ips, i);
    EXPECT_NE(nullptr, name);
    int flags = (int)ares_iface_ips_get_flags(ips, i);
    EXPECT_NE(0, (int)flags);
    EXPECT_NE(nullptr, ares_iface_ips_get_addr(ips, i));
    EXPECT_NE(0, ares_iface_ips_get_netmask(ips, i));
    if (flags & ARES_IFACE_IP_LINKLOCAL && flags & ARES_IFACE_IP_V6) {
      /* Hmm, seems not to work at least on MacOS
       * EXPECT_NE(0, ares_iface_ips_get_ll_scope(ips, i));
       */
    } else {
      EXPECT_EQ(0, ares_iface_ips_get_ll_scope(ips, i));
    }
    unsigned int idx = ares_os_if_nametoindex(name);
    EXPECT_NE(0, idx);
    char namebuf[256];
    EXPECT_EQ(std::string(ares_os_if_indextoname(idx, namebuf, sizeof(namebuf))), std::string(name));
  }


  /* Negative checking */
  ares_iface_ips_get_name(ips, ares_iface_ips_cnt(ips));
  ares_iface_ips_get_flags(ips, ares_iface_ips_cnt(ips));
  ares_iface_ips_get_addr(ips, ares_iface_ips_cnt(ips));
  ares_iface_ips_get_netmask(ips, ares_iface_ips_cnt(ips));
  ares_iface_ips_get_ll_scope(ips, ares_iface_ips_cnt(ips));

  ares_iface_ips(NULL, ARES_IFACE_IP_DEFAULT, NULL);
  ares_iface_ips_cnt(NULL);
  ares_iface_ips_get_name(NULL, 0);
  ares_iface_ips_get_flags(NULL, 0);
  ares_iface_ips_get_addr(NULL, 0);
  ares_iface_ips_get_netmask(NULL, 0);
  ares_iface_ips_get_ll_scope(NULL, 0);
  ares_iface_ips_destroy(NULL);
  ares_os_if_nametoindex(NULL);
  ares_os_if_indextoname(0, NULL, 0);

  ares_iface_ips_destroy(ips);
}

TEST_F(LibraryTest, IfaceIPsAllocFail)
{
  /* Enumerating the interfaces allocates the result object, its array, and an
   * entry and a copy of the interface name for each address.  Failing each of
   * those in turn must end in ARES_ENOMEM with a NULL out pointer, or in a
   * complete result once the failing allocation number is past the end. */
  ares_status_t     status;
  ares_iface_ips_t *ips      = NULL;
  ares_iface_ips_t *complete = NULL;
  size_t            i;

  status = ares_iface_ips(&complete, ARES_IFACE_IP_DEFAULT, NULL);
  EXPECT_TRUE(status == ARES_SUCCESS || status == ARES_ENOTIMP);

  /* Not implemented, can't run tests */
  if (status == ARES_ENOTIMP) {
    return;
  }

  EXPECT_NE(nullptr, complete);
  ares_iface_ips_destroy(complete);

  for (i = 1; i <= 64; i++) {
    SCOPED_TRACE(i);
    ips = NULL;
    SetAllocFail((int)i);
    status = ares_iface_ips(&ips, ARES_IFACE_IP_DEFAULT, NULL);
    ClearFails();
    EXPECT_TRUE(status == ARES_SUCCESS || status == ARES_ENOMEM);
    if (status == ARES_SUCCESS) {
      EXPECT_NE(nullptr, ips);
      ares_iface_ips_destroy(ips);
    } else {
      EXPECT_EQ(nullptr, ips);
    }
  }
}
#  endif

TEST_F(LibraryTest, DNSParseQuestion)
{
  /* Header and question for www.example.com A IN, then an A record cut off
   * two bytes into its RDATA */
  unsigned char       msg[]  = { 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01,
                                 0x00, 0x00, 0x00, 0x00, 0x03, 'w',  'w',  'w',
                                 0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
                                 0x03, 'c',  'o',  'm',  0x00, 0x00, 0x01, 0x00,
                                 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00,
                                 0x00, 0x00, 0x3C, 0x00, 0x04, 0x01, 0x02 };
  ares_dns_record_t  *dnsrec = NULL;
  const char         *name   = NULL;
  ares_dns_rec_type_t qtype;
  ares_dns_class_t    qclass;

  /* The full parser rejects it ... */
  EXPECT_NE(ARES_SUCCESS, ares_dns_parse(msg, sizeof(msg), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);

  /* ... but the header and question are intact */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse_question(msg, sizeof(msg), &dnsrec));
  ASSERT_NE(nullptr, dnsrec);
  EXPECT_EQ(0x1234, ares_dns_record_get_id(dnsrec));
  EXPECT_EQ((size_t)1, ares_dns_record_query_cnt(dnsrec));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_get(dnsrec, 0, &name, &qtype, &qclass));
  EXPECT_STREQ("www.example.com", name);
  EXPECT_EQ(ARES_REC_TYPE_A, qtype);
  EXPECT_EQ(ARES_CLASS_IN, qclass);
  EXPECT_EQ((size_t)0, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));
  ares_dns_record_destroy(dnsrec);

  /* Question cut short */
  dnsrec = (ares_dns_record_t *)1;
  EXPECT_NE(ARES_SUCCESS, ares_dns_parse_question(msg, 20, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);

  /* Shorter than a header */
  dnsrec = (ares_dns_record_t *)1;
  EXPECT_NE(ARES_SUCCESS, ares_dns_parse_question(msg, 4, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);

  /* No question */
  msg[5] = 0;
  EXPECT_EQ(ARES_EBADRESP, ares_dns_parse_question(msg, sizeof(msg), &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);

  /* Two questions */
  msg[5] = 2;
  EXPECT_EQ(ARES_EBADRESP, ares_dns_parse_question(msg, sizeof(msg), &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);

  /* Invalid arguments; a valid output pointer is still cleared */
  dnsrec = reinterpret_cast<ares_dns_record_t *>(msg);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_parse_question(NULL, 1, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
  dnsrec = reinterpret_cast<ares_dns_record_t *>(msg);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_parse_question(msg, 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_parse_question(msg, sizeof(msg), NULL));
}

TEST_F(LibraryTest, HtableMisuse) {
  EXPECT_EQ(NULL, ares_htable_create(NULL, NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_insert(NULL, NULL));
  EXPECT_EQ(NULL, ares_htable_get(NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_remove(NULL, NULL));
  EXPECT_EQ((size_t)0, ares_htable_num_keys(NULL));
}

TEST_F(LibraryTest, URISetEmptyPath)
{
  ares_uri_t *uri = ares_uri_create();
  char       *out = NULL;
  ASSERT_NE(nullptr, uri);

  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_scheme(uri, "dns"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_host(uri, "192.0.2.1"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_path(uri, "/old"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_path(uri, ""));
  EXPECT_EQ(nullptr, ares_uri_get_path(uri));

  EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, uri));
  EXPECT_STREQ("dns://192.0.2.1", out);
  ares_free(out);

  ares_uri_destroy(uri);
}

TEST_F(LibraryTest, URITerminalDotSegments)
{
  const struct {
    const char *path;
    const char *expected;
  } tests[] = {
    { "/path/.",             "/path/"        },
    { "/path/child/..",      "/path/"        },
    { "/path/child/../.",    "/path/"        },
    { "/.",                  "/"             },
    { "/path/..",            "/"             },
    { "/path/.hidden",       "/path/.hidden" },
    { "/path/child/../file", "/path/file"    },
  };

  ares_uri_t *uri = ares_uri_create();
  ASSERT_NE(nullptr, uri);

  for (const auto &test : tests) {
    EXPECT_EQ(ARES_SUCCESS, ares_uri_set_path(uri, test.path));
    EXPECT_STREQ(test.expected, ares_uri_get_path(uri));
  }

  ares_uri_destroy(uri);
}

TEST_F(LibraryTest, URIQueryPlusRoundTrip)
{
  ares_uri_t *uri = nullptr;
  char       *out = nullptr;

  /* A literal '+' in a query key or value must be written percent-encoded so
   * that parsing the URI back yields the same key and value, instead of two
   * spaces.  The parser accepts both '+' and "%2B" for compatibility. */
  uri = ares_uri_create();
  ASSERT_NE(nullptr, uri);
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_scheme(uri, "https"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_host(uri, "www.example.com"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_query_key(uri, "a+b", "c+d"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, uri));
  EXPECT_STREQ("https://www.example.com?a%2Bb=c%2Bd", out);
  ares_free(out);
  out = nullptr;
  ares_uri_destroy(uri);
  uri = nullptr;

  EXPECT_EQ(ARES_SUCCESS,
            ares_uri_parse(&uri, "https://www.example.com?a%2Bb=c%2Bd"));
  ASSERT_NE(nullptr, uri);
  {
    size_t n    = 0;
    char **keys = ares_uri_get_query_keys(uri, &n);
    ASSERT_EQ((size_t)1, n);
    EXPECT_STREQ("a+b", keys[0]);
    ares_free_array(keys, n, ares_free);
  }
  EXPECT_STREQ("c+d", ares_uri_get_query_key(uri, "a+b"));
  ares_uri_destroy(uri);

  /* The encoded form from an already-valid URI is preserved on write. */
  uri = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_uri_parse(&uri, "https://www.example.com?%2B=a"));
  ASSERT_NE(nullptr, uri);
  {
    size_t n    = 0;
    char **keys = ares_uri_get_query_keys(uri, &n);
    ASSERT_EQ((size_t)1, n);
    EXPECT_STREQ("+", keys[0]);
    ares_free_array(keys, n, ares_free);
  }
  EXPECT_STREQ("a", ares_uri_get_query_key(uri, "+"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, uri));
  EXPECT_STREQ("https://www.example.com?%2B=a", out);
  ares_free(out);
  ares_uri_destroy(uri);

  /* A raw '+' is still read as a space, matching form-encoded URLs. */
  uri = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_uri_parse(&uri, "https://www.example.com?+=a"));
  ASSERT_NE(nullptr, uri);
  EXPECT_STREQ("a", ares_uri_get_query_key(uri, " "));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, uri));
  EXPECT_STREQ("https://www.example.com?%20=a", out);
  ares_free(out);
  ares_uri_destroy(uri);
}

TEST_F(LibraryTest, URINumQueryKeys)
{
  ares_uri_t *uri = nullptr;

  EXPECT_EQ((size_t)0, ares_uri_num_query_keys(NULL));

  ASSERT_EQ(ARES_SUCCESS, ares_uri_parse(&uri, "dns://1.2.3.4"));
  EXPECT_EQ((size_t)0, ares_uri_num_query_keys(uri));
  ares_uri_destroy(uri);

  /* Keys without a value are counted too */
  uri = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_uri_parse(&uri, "dns://1.2.3.4?a=1&b&c=3"));
  EXPECT_EQ((size_t)3, ares_uri_num_query_keys(uri));
  ares_uri_destroy(uri);
}

TEST_F(LibraryTest, URIGetQueryKeyWithoutValue)
{
  static const struct {
    const char *uri;
    const char *val; /* Expected value of the key "a" */
    const char *out; /* Expected written form */
  } tests[] = {
    { "dns://1.2.3.4?a=b", "b",     "dns://1.2.3.4?a=b" },
    { "dns://1.2.3.4?a=",  "",      "dns://1.2.3.4?a"   },
    { "dns://1.2.3.4?a",   "",      "dns://1.2.3.4?a"   },
    { "dns://1.2.3.4?c=d", nullptr, "dns://1.2.3.4?c=d" },
    { "dns://1.2.3.4",     nullptr, "dns://1.2.3.4"     }
  };

  for (const auto &test : tests) {
    ares_uri_t *uri = nullptr;
    char       *out = nullptr;

    ASSERT_EQ(ARES_SUCCESS, ares_uri_parse(&uri, test.uri)) << test.uri;
    EXPECT_STREQ(test.val, ares_uri_get_query_key(uri, "a")) << test.uri;
    EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, uri)) << test.uri;
    EXPECT_STREQ(test.out, out);
    ares_free(out);
    ares_uri_destroy(uri);
  }
}

TEST_F(LibraryTest, URI) {
  struct {
    ares_bool_t success;
    const char *uri;
    const char *alt_match_uri;
  } tests[] = {
    { ARES_TRUE,  "https://www.example.com",                                     NULL                                              },
    { ARES_TRUE,  "https://www.example.com:8443",                                NULL                                              },
    { ARES_TRUE,  "https://user:password@www.example.com",                       NULL                                              },
    { ARES_TRUE,  "https://user%25:password@www.example.com",                    NULL                                              },
    { ARES_TRUE,  "https://user:password%25@www.example.com",                    NULL                                              },
    { ARES_TRUE,  "https://user@www.example.com",                                NULL                                              },
    { ARES_TRUE,  "https://user@www.example.com:8443",                           NULL                                              },
    { ARES_TRUE,  "dns://user@[fe80::1]:53",                                     NULL                                              },
    { ARES_FALSE, "https://user@www.example.com:8443@evil.example.com",
     NULL                                                                                                                          }, /* ambiguous authority, '@' not valid in host */
    { ARES_TRUE,  "https://www.example.com/path",                                NULL                                              },
    { ARES_TRUE,  "https://www.example.com/path/",                               NULL                                              },
    { ARES_TRUE,  "https://www.example.com/a/../",                               "https://www.example.com/"                        },
    { ARES_TRUE,  "https://www.example.com/../a/",
     "https://www.example.com/a/"                                                                                                  },
    { ARES_TRUE,  "https://www.example.com/.././../a/",
     "https://www.example.com/a/"                                                                                                  },
    { ARES_TRUE,  "https://www.example.com/.././../a//b/c/d/../../",
     "https://www.example.com/a/b/"                                                                                                },
    { ARES_TRUE,  "https://www.example.com?key=val",                             NULL                                              },
    { ARES_TRUE,  "https://www.example.com?key",                                 NULL                                              },
    { ARES_TRUE,
     "https://www.example.com?key=",                                             "https://www.example.com?key"                     },
    { ARES_TRUE,  "https://www.example.com#fragment",                            NULL                                              },
    { ARES_TRUE,  "https://user:password@www.example.com/path",                  NULL                                              },
    { ARES_TRUE,  "https://user:password@www.example.com/path#fragment",         NULL                                              },
    { ARES_TRUE,  "https://user:password@www.example.com/path?key=val",          NULL                                              },
    { ARES_TRUE,  "https://user:password@www.example.com/path?key=val#fragment",
     NULL                                                                                                                          },
    { ARES_TRUE,
     "https://user:password@www.example.com/path?key=val#fragment/with?chars",   NULL                                              },
    { ARES_TRUE,  "HTTPS://www.example.com",                                     "https://www.example.com"                         },
    { ARES_TRUE,  "https://www.example.com?key=hello+world",
     "https://www.example.com?key=hello%20world"                                                                                   },
    { ARES_TRUE,  "https://www.example.com?key=val%26",                          NULL                                              },
    { ARES_TRUE,  "https://www.example.com?key%26=val",                          NULL                                              },
    { ARES_TRUE,  "https://www.example.com?key=Aa2-._~/?!$'()*,;:@",             NULL                                              },
    { ARES_TRUE,
     "https://www.example.com?key1=val1&key2=val2&key3=val3&key4=val4",          "ignore"                                          }, /* keys get randomized, can't match */
    { ARES_TRUE,
     "https://"
      "www.example.com?key=%41%61%32%2D%2E%5f%7e%2F%3F%21%24%27%28%29%2a%2C%3b%"
      "3a%40",                                                                   "https://www.example.com?key=Aa2-._~/?!$'()*,;:@" },
    { ARES_TRUE,  "dns+tls://192.168.1.1:53",                                    NULL                                              },
    { ARES_TRUE,  "dns+tls://[fe80::1]:53",                                      NULL                                              },
    { ARES_TRUE,  "dns://[fe80::b542:84df:1719:65e3%en0]",                       NULL                                              },
    /* RFC 6874 section 2 unreserved character in a zone identifier */
    { ARES_TRUE,  "dns://[fe80::1%br-test0]:53",                                 NULL                                              },
    /* A space is not an unreserved character */
    { ARES_FALSE, "dns://[fe80::1%br test0]",                                    NULL                                              },
    { ARES_TRUE,  "dns+tls://[fe80:00::00:1]:53",                                "dns+tls://[fe80::1]:53"                          },
    { ARES_TRUE,  "d.n+s-tls://www.example.com",                                 NULL                                              },
    { ARES_FALSE, "dns*tls://www.example.com",
     NULL                                                                                                                          }, /* invalid scheme character */
    { ARES_FALSE, "0dns://www.example.com",
     NULL                                                                                                                          }, /* dns can't start with digits */
    { ARES_FALSE, "https://www.example.com?key=val%01",
     NULL                                                                                                                          }, /* non-printable character */
    { ARES_FALSE, "abcdef0123456789://www.example.com",
     NULL                                                                                                                          }, /* scheme too long */
    { ARES_FALSE, "www.example.com",                                             NULL                                              }, /* missing scheme */
    { ARES_FALSE, "https://www.example.com?key=val%0",
     NULL                                                                                                                          }, /* truncated uri-encoding */
    { ARES_FALSE, "https://www.example.com?key=val%AZ",
     NULL                                                                                                                          }, /* invalid uri-encoding sequence */
    { ARES_FALSE, "https://www.example.com?key=hello world",
     NULL                                                                                                                          }, /* invalid character in query value */
    { ARES_FALSE, "https://:password@www.example.com",
     NULL                                                                                                                          }, /* can't have password without username */
    { ARES_FALSE, "dns+tls://[fe8G::1]",                                         NULL                                              }, /* invalid ipv6 address */

    { ARES_FALSE, NULL,                                                          NULL                                              }
  };
  size_t i;

  for (i=0; tests[i].uri != NULL; i++) {
    ares_uri_t *uri = NULL;
    ares_status_t status;

    if (verbose) std::cerr << "Testing " << tests[i].uri << std::endl;
    status = ares_uri_parse(&uri, tests[i].uri);
    if (tests[i].success) {
      EXPECT_EQ(ARES_SUCCESS, status);
    } else {
      EXPECT_NE(ARES_SUCCESS, status);
    }

    if (status == ARES_SUCCESS) {
      char *out = NULL;
      EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, uri));
      if (tests[i].alt_match_uri == NULL || strcmp(tests[i].alt_match_uri, "ignore") != 0) {
        EXPECT_STRCASEEQ(tests[i].alt_match_uri == NULL?tests[i].uri:tests[i].alt_match_uri, out);
      }
      ares_free(out);
    }
    ares_uri_destroy(uri);
  }

  /* Invalid tests  */
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_scheme(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_scheme(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_username(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_username(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_password(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_password(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_host(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_host(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_port(NULL, 0));
  EXPECT_EQ(0, ares_uri_get_port(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_path(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_path(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_query_key(NULL, NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_del_query_key(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_query_key(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_query_keys(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_fragment(NULL, NULL));
  EXPECT_EQ(nullptr, ares_uri_get_fragment(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_write_buf(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_write(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_parse_buf(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_uri_parse_buf(NULL, NULL));
}

TEST_F(LibraryTest, URIScopeIdCharset)
{
  /* RFC 6874 section 2: the zone identifier of an IPv6 literal in a URI is
   * made of unreserved characters (letters, digits, '-', '.', '_', '~').
   * Accepting unreserved characters instead of only letters and digits allows
   * common interface names such as "br-test0" and "veth_1.2" to survive
   * ares_get_servers_csv() and ares_dup() without emitting characters that are
   * invalid in a URI authority. */
  static const char unreserved[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_~";
  static const char *bad[] = {
    "fe80::1%",          /* empty */
    "fe80::1%br test0",  /* space */
    "fe80::1%br/test0",  /* path delimiter */
    "fe80::1%br%test0",  /* second % */
    "fe80::1%br,test0",  /* server delimiter */
    "fe80::1%br]test0",  /* closes the address */
    "fe80::1%br\\test0", /* backslash */
    "fe80::1%br:test0",  /* colon */
    "fe80::1%br{test0",  /* left brace */
    "fe80::1%br}test0",  /* right brace */
  };
  ares_uri_t *uri = ares_uri_create();
  size_t      i;
  char        host[64];

  ASSERT_NE(nullptr, uri);

  /* Every character of the unreserved set, on its own and all together */
  for (i = 0; unreserved[i] != 0; i++) {
    snprintf(host, sizeof(host), "fe80::1%%x%cx", unreserved[i]);
    EXPECT_EQ(ARES_SUCCESS, ares_uri_set_host(uri, host))
      << "character " << unreserved[i];
  }
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_host(uri, "fe80::1%az09.-_~"));
  EXPECT_STREQ("fe80::1%az09.-_~", ares_uri_get_host(uri));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_host(uri, "fe80::1%br-test0"));
  EXPECT_STREQ("fe80::1%br-test0", ares_uri_get_host(uri));

  /* Nothing outside the class */
  for (i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
    SCOPED_TRACE(bad[i]);
    EXPECT_NE(ARES_SUCCESS, ares_uri_set_host(uri, bad[i]));
  }

  /* A zone identifier is still only allowed on an IPv6 literal */
  EXPECT_NE(ARES_SUCCESS, ares_uri_set_host(uri, "192.0.2.1%br-test0"));

  ares_uri_destroy(uri);
}

TEST_F(LibraryTest, URISafeBuffersAndBounds)
{
  ares_uri_t *uri = ares_uri_create();
  char       *out = nullptr;
  int         i;

  ASSERT_NE(nullptr, uri);

  /* Scheme maximum length is 15 characters (sizeof(uri->scheme) - 1) */
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_scheme(uri, "abcdefghijklmno"));
  EXPECT_STREQ("abcdefghijklmno", ares_uri_get_scheme(uri));
  EXPECT_EQ(ARES_EBADSTR, ares_uri_set_scheme(uri, "abcdefghijklmnop"));
  EXPECT_STREQ("abcdefghijklmno", ares_uri_get_scheme(uri));
  EXPECT_EQ(ARES_EBADSTR, ares_uri_set_scheme(uri, ""));
  EXPECT_EQ(ARES_EBADSTR, ares_uri_set_scheme(uri, "1abc"));
  EXPECT_EQ(ARES_EBADSTR, ares_uri_set_scheme(uri, "ab_c"));

  {
    ares_uri_t *parsed = nullptr;
    EXPECT_EQ(ARES_EBADSTR,
              ares_uri_parse(&parsed, "abcdefghijklmnop://www.example.com"));
    EXPECT_EQ(nullptr, parsed);
  }

  /* Normalized IPv6 + '%' + scope must not silently truncate in uri->host.
   * "::ffff:6464:6464" (16 chars) normalizes to "::ffff:100.100.100.100"
   * (22 chars), so a 238-char scope fits in the 255-char input limit but
   * expands to 261 chars (>= sizeof(uri->host)). */
  {
    std::string too_long = "::ffff:6464:6464%" + std::string(238, 'a');
    std::string max_fit  = "::ffff:6464:6464%" + std::string(232, 'a');
    std::string expected = "::ffff:100.100.100.100%" + std::string(232, 'a');

    EXPECT_EQ((size_t)255, too_long.size());
    EXPECT_EQ(ARES_EFORMERR, ares_uri_set_host(uri, too_long.c_str()));

    EXPECT_EQ(ARES_SUCCESS, ares_uri_set_host(uri, max_fit.c_str()));
    EXPECT_STREQ(expected.c_str(), ares_uri_get_host(uri));
  }

  /* Invalid host inputs containing '%' */
  EXPECT_EQ(ARES_EBADNAME, ares_uri_set_host(uri, "%en0"));
  EXPECT_EQ(ARES_EBADNAME, ares_uri_set_host(uri, "\xff%en0"));

  /* Empty password allowed; empty username rejected */
  {
    ares_uri_t *parsed = nullptr;
    EXPECT_EQ(ARES_SUCCESS,
              ares_uri_parse(&parsed, "https://user:@www.example.com"));
    ASSERT_NE(nullptr, parsed);
    EXPECT_STREQ("user", ares_uri_get_username(parsed));
    EXPECT_STREQ("", ares_uri_get_password(parsed));
    EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, parsed));
    EXPECT_STREQ("https://user@www.example.com", out);
    ares_free(out);
    out = nullptr;
    ares_uri_destroy(parsed);
    parsed = nullptr;

    EXPECT_EQ(ARES_EBADSTR,
              ares_uri_parse(&parsed, "https://@www.example.com"));
    EXPECT_EQ(nullptr, parsed);
    EXPECT_EQ(ARES_EBADSTR,
              ares_uri_parse(&parsed, "https://:pass@www.example.com"));
    EXPECT_EQ(nullptr, parsed);
  }

  /* Percent-decoding error handling across URI components */
  {
    static const char *bad_uris[] = {
      "https://user%2@www.example.com",       /* truncated user hex */
      "https://user:pass%00@www.example.com", /* NUL in password */
      "https://www.example.com/path%",        /* trailing % in path */
      "https://www.example.com/path%1",       /* truncated path hex */
      "https://www.example.com/path%ZZ",      /* invalid path hex */
      "https://www.example.com/path%1f",      /* non-printable path */
      "https://www.example.com/path%7f",      /* DEL in path */
      "https://www.example.com?k%2=v",        /* truncated query key */
      "https://www.example.com?k=v%",         /* trailing % in query */
      "https://www.example.com#frag%2",       /* truncated fragment */
      "https://www.example.com#frag%00",      /* NUL in fragment */
    };
    size_t idx;
    for (idx = 0; idx < sizeof(bad_uris) / sizeof(*bad_uris); idx++) {
      ares_uri_t *parsed = nullptr;
      SCOPED_TRACE(bad_uris[idx]);
      EXPECT_EQ(ARES_EBADSTR, ares_uri_parse(&parsed, bad_uris[idx]));
      EXPECT_EQ(nullptr, parsed);
    }
  }

  /* Empty query value encoding and multi-key query write */
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_scheme(uri, "https"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_host(uri, "www.example.com"));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_set_query_key(uri, "empty", ""));
  EXPECT_EQ(ARES_SUCCESS, ares_uri_write(&out, uri));
  EXPECT_STREQ("https://www.example.com?empty=", out);
  ares_free(out);
  out = nullptr;

  /* Allocation failure handling on set_scheme, set_host, parse, write */
  ClearFails();
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_uri_set_scheme(uri, "https"));
  ClearFails();

  for (i = 1; i <= 16; i++) {
    ares_status_t status;
    SCOPED_TRACE(i);
    SetAllocFail(i);
    status = ares_uri_set_host(uri, "fe80::1%en0");
    ClearFails();
    if (status == ARES_SUCCESS) {
      break;
    }
    EXPECT_EQ(ARES_ENOMEM, status);
  }
  EXPECT_STREQ("fe80::1%en0", ares_uri_get_host(uri));

  for (i = 1; i <= 64; i++) {
    ares_uri_t   *parsed = nullptr;
    ares_status_t status;
    SCOPED_TRACE(i);
    SetAllocFail(i);
    status = ares_uri_parse(&parsed,
                            "https://u%201:p%202@[fe80::1%en0]:8443"
                            "/a%20b/c/..?k+1=v%201&k2=v2#f%201");
    ClearFails();
    if (status == ARES_SUCCESS) {
      ASSERT_NE(nullptr, parsed);
      for (int j = 1; j <= 64; j++) {
        char         *written = nullptr;
        ares_status_t wstatus;
        SCOPED_TRACE(j);
        SetAllocFail(j);
        wstatus = ares_uri_write(&written, parsed);
        ClearFails();
        if (wstatus == ARES_SUCCESS) {
          EXPECT_NE(nullptr, written);
          ares_free(written);
          break;
        }
        EXPECT_EQ(ARES_ENOMEM, wstatus);
        EXPECT_EQ(nullptr, written);
      }
      ares_uri_destroy(parsed);
      break;
    }
    EXPECT_EQ(ARES_ENOMEM, status);
    EXPECT_EQ(nullptr, parsed);
  }

  ares_uri_destroy(uri);
}

TEST_F(LibraryTest, PUNYCODE) {
  struct {
    const char *input;
    const char *output;
  } tests[] = {
    { "www.google.com",      "www.google.com"                   },
    { "www.bücher.com",      "www.xn--bcher-kva.com"            },
    { "www.büücher.com",     "www.xn--bcher-kvaa.com"           },
    { "www.bücüher.com",     "www.xn--bcher-kvab.com"           },
    { "www.bücherü.com",     "www.xn--bcher-kvae.com"           },
    { "www.ýbücher.com",     "www.xn--bcher-kvaf.com"           },
    { "www.übücher.com",     "www.xn--bcher-jvab.com"           },
    { "www.München.com",     "www.xn--Mnchen-3ya.com"           },
    { "www.München-Ost.com", "www.xn--Mnchen-Ost-9db.com"       },
    { "bücher.München.com",  "xn--bcher-kva.xn--Mnchen-3ya.com" },
    { "www.abæcdöef.com",    "www.xn--abcdef-qua4k.com"         },
    { "www.правда.com",      "www.xn--80aafi6cg.com"            },
    { "www.ยจฆฟคฏข.com",     "www.xn--22cdfh1b8fsa.com"         },
    { "www.도메인.com",        "www.xn--hq1bm8jm9l.com"           },
    { "www.ドメイン名例.com",  "www.xn--eckwd4c7cu47r2wf.com"     },
    /* Supplementary plane codepoint exercising 4-byte UTF-8 in both
     * directions: U+10348 GOTHIC LETTER HWAIR */
    { "\xF0\x90\x8D\x88.com", "xn--2c8c.com"                     },
    /* Trailing dot (fully-qualified) round-trips */
    { "www.bücher.com.",     "www.xn--bcher-kva.com."           },
    /* RFC 3492 Section 7.1 sample strings (as single-label domains) */
    /* (B) Chinese (simplified) */
    { "他们为什么不说中文",
      "xn--ihqwcrb4cv8a8dqg056pqjye"                             },
    /* (C) Chinese (traditional) */
    { "他們爲什麽不說中文",
      "xn--ihqwctvzc91f659drss3x8bo0yb"                          },
    /* (D) Czech */
    { "Pročprostěnemluvíčesky",
      "xn--Proprostnemluvesky-uyb24dma41a"                       },
    /* (E) Hebrew */
    { "למההםפשוטלאמדבריםעברית",
      "xn--4dbcagdahymbxekheh6e0a7fei0b"                         },
    /* (G) Japanese */
    { "なぜみんな日本語を話してくれないのか",
      "xn--n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa"               },
    /* (I) Russian */
    { "почемужеонинеговорятпорусски",
      "xn--b1abfaaepdrnnbgefbadotcwatmq2g4l"                     },
    /* (K) Vietnamese */
    { "TạisaohọkhôngthểchỉnóitiếngViệt",
      "xn--TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g"         },
    /* (L) Japanese title with digits in the basic codepoint segment */
    { "3年B組金八先生",
      "xn--3B-ww4c5e180e575a65lsy2b"                             },
    { NULL, NULL }
  };
  size_t i;

  for (i=0; tests[i].input != NULL; i++) {
    ares_status_t status;
    char *encoded = NULL;
    char *decoded = NULL;

    if (verbose) std::cerr << "Testing " << tests[i].input << std::endl;
    status = ares_punycode_encode_domain(tests[i].input, &encoded);
    EXPECT_EQ(ARES_SUCCESS, status);

    if (status == ARES_SUCCESS) {
      EXPECT_STREQ(tests[i].output, encoded);

      status = ares_punycode_decode_domain(tests[i].output, &decoded);
      EXPECT_EQ(ARES_SUCCESS, status);

      EXPECT_STREQ(tests[i].input, decoded);
    }
    ares_free(decoded);
    ares_free(encoded);
  }

  /* The ACE prefix is case-insensitive on decode as per RFC 5890 */
  {
    char *decoded = NULL;
    EXPECT_EQ(ARES_SUCCESS,
              ares_punycode_decode_domain("XN--FSQ.com", &decoded));
    EXPECT_STREQ("例.com", decoded);
    ares_free(decoded);
    decoded = NULL;
    EXPECT_EQ(ARES_SUCCESS,
              ares_punycode_decode_domain("Xn--fsq.com", &decoded));
    EXPECT_STREQ("例.com", decoded);
    ares_free(decoded);
  }

  /* Empty domains trivially round-trip */
  {
    char *out = NULL;
    EXPECT_EQ(ARES_SUCCESS, ares_punycode_encode_domain("", &out));
    EXPECT_STREQ("", out);
    ares_free(out);
    out = NULL;
    EXPECT_EQ(ARES_SUCCESS, ares_punycode_decode_domain("", &out));
    EXPECT_STREQ("", out);
    ares_free(out);
  }

  /* Invalid tests  */
  EXPECT_NE(ARES_SUCCESS, ares_punycode_encode_domain(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_punycode_encode_domain("www.bücher.com", NULL));

  /* Invalid UTF-8 must be rejected, not decoded to garbage */
  struct {
    const char *input;
    const char *descr;
  } invalid_utf8[] = {
    { "www.b\xC3.com",             "truncated 2-byte sequence"          },
    { "www.b\xC3\x28.com",         "invalid continuation byte"          },
    { "www.b\xC0\xAF.com",         "overlong encoding"                  },
    { "www.b\xED\xA0\x80.com",     "UTF-16 surrogate half"              },
    { "www.b\xF4\x90\x80\x80.com", "codepoint beyond U+10FFFF"          },
    { "www.b\xF0\x9F\x98",         "truncated 4-byte sequence at end"   },
    { "www.b\xFF.com",             "invalid lead byte"                  },
    { NULL, NULL }
  };
  for (i=0; invalid_utf8[i].input != NULL; i++) {
    char *encoded = NULL;
    if (verbose) std::cerr << "Testing " << invalid_utf8[i].descr << std::endl;
    EXPECT_NE(ARES_SUCCESS,
              ares_punycode_encode_domain(invalid_utf8[i].input, &encoded))
      << invalid_utf8[i].descr;
    ares_free(encoded);
  }

  // A label that can never fit in 63 octets is rejected.  Use distinct code
  // points: a single repeated one never reaches the slow encoding path.
  {
    std::string big_label;
    char       *encoded = NULL;
    for (unsigned int cp = 0x4E00; cp < 0x4E00 + 2000; cp++) {
      big_label += (char)(0xE0 | (cp >> 12));
      big_label += (char)(0x80 | ((cp >> 6) & 0x3F));
      big_label += (char)(0x80 | (cp & 0x3F));
    }
    big_label += ".com";
    EXPECT_EQ(ARES_EBADNAME,
              ares_punycode_encode_domain(big_label.c_str(), &encoded));
    EXPECT_EQ(nullptr, encoded);
  }

  /* Invalid punycode decode must error, not emit invalid unicode */
  struct {
    const char *input;
    const char *descr;
  } invalid_puny[] = {
    { "xn--999999999",   "overflow"                          },
    { "xn--a-b!c",       "invalid punycode digit"            },
    { "xn--a-rc4g",      "decodes to a UTF-16 surrogate half" },
    { "xn--9",           "truncated variable-length integer" },
    /* RFC 3492 Section 6.2: the delimiter is only consumed when more than
     * zero basic codepoints precede it; a leading '-' is part of the
     * extended string and is not a valid digit */
    { "xn---baa",        "leading delimiter, no basic codepoints" },
    /* An encoded label longer than the 63 octet DNS limit is rejected
     * before any decode work is performed */
    { "xn--aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "encoded label exceeds 63 octets" },
    { NULL, NULL }
  };
  for (i=0; invalid_puny[i].input != NULL; i++) {
    char *decoded = NULL;
    if (verbose) std::cerr << "Testing " << invalid_puny[i].descr << std::endl;
    EXPECT_NE(ARES_SUCCESS,
              ares_punycode_decode_domain(invalid_puny[i].input, &decoded))
      << invalid_puny[i].descr;
    ares_free(decoded);
  }

  /* Malformed punycode is ARES_EBADNAME specifically: a truncated
   * variable-length integer must not leak the buf layer's ARES_EBADRESP */
  {
    char *decoded = NULL;
    EXPECT_EQ(ARES_EBADNAME, ares_punycode_decode_domain("xn--9", &decoded));
    ares_free(decoded);
  }

  /* A label whose encoded form exceeds the 63 octet DNS limit is rejected */
  {
    std::string toolong;
    char       *encoded = NULL;
    for (i = 0; i < 60; i++) {
      toolong += "ü";
    }
    toolong += ".com";
    EXPECT_EQ(ARES_EBADNAME,
              ares_punycode_encode_domain(toolong.c_str(), &encoded));
    ares_free(encoded);
  }
}

TEST_F(LibraryTest, IDNA) {
  struct {
    ares_status_t status;
    const char   *input;
    const char   *output;
    const char   *descr;
  } tests[] = {
    /* No-op for plain ascii */
    { ARES_SUCCESS,  "www.example.com",   "www.example.com",
      "plain ascii" },
    /* ASCII is lowercased for canonical form */
    { ARES_SUCCESS,  "WWW.EXAMPLE.COM",   "www.example.com",
      "ascii lowercased" },
    /* Unicode casefolding is applied before punycode (unlike the raw
     * punycode API which preserves case) */
    { ARES_SUCCESS,  "www.München.com",   "www.xn--mnchen-3ya.com",
      "unicode casefold" },
    /* Ignored codepoints are removed: U+00AD SOFT HYPHEN.  Spelled in
     * explicit bytes since the raw codepoint is invisible: an editor
     * silently stripping it would leave this case testing nothing */
    { ARES_SUCCESS,  "exam\xC2\xADple.com", "example.com",
      "soft hyphen ignored" },
    /* Label separator variants map to '.': U+3002 IDEOGRAPHIC FULL STOP */
    { ARES_SUCCESS,  "例。com",       "xn--fsq.com",
      "ideographic full stop" },
    /* Deviation characters are valid in nontransitional processing */
    { ARES_SUCCESS,  "faß.de",            "xn--fa-hia.de",
      "sharp s deviation" },
    /* Multi-codepoint compatibility mappings must not be truncated:
     * U+2167 ROMAN NUMERAL EIGHT maps to 'viii' (4 codepoints) */
    { ARES_SUCCESS,  "Ⅷ.example.com",     "viii.example.com",
      "roman numeral viii" },
    /* U+2152 VULGAR FRACTION ONE TENTH maps to '1⁄10' (4 codepoints,
     * including non-ascii U+2044 FRACTION SLASH which is disallowed) */
    { ARES_EBADNAME, "⅒.example.com",     NULL,
      "vulgar fraction one tenth" },
    /* Underscore is in widespread DNS use and must pass through even
     * though the IDNA2008 NV8 exclusions would reject it */
    { ARES_SUCCESS,  "_dmarc.bücher.com", "_dmarc.xn--bcher-kva.com",
      "underscore passthrough" },
    /* Disallowed codepoints are rejected: U+FFFD REPLACEMENT CHARACTER */
    { ARES_EBADNAME, "exam�ple.com", NULL,
      "replacement char disallowed" },
    /* Emoji are excluded by IDNA2008 (NV8).  U+1F600 is spelled in explicit
     * UTF-8 bytes: MSVC without /utf-8 mangles \U escapes beyond the
     * Windows-1252 execution charset into '?' */
    { ARES_EBADNAME, "\xF0\x9F\x98\x80.com", NULL,
      "emoji disallowed" },
    /* An already-encoded label is ASCII and passes through unmodified, no
     * double-encoding */
    { ARES_SUCCESS,  "xn--bcher-kva.de",  "xn--bcher-kva.de",
      "already encoded passthrough" },
    /* Fullwidth characters map to their ASCII equivalents, lowercased:
     * U+FF21..U+FF23 FULLWIDTH LATIN CAPITAL LETTER A..C */
    { ARES_SUCCESS,  "ＡＢＣ.com",         "abc.com",
      "fullwidth mapped to ascii" },
    /* ZWNJ (U+200C) is a deviation codepoint kept by nontransitional
     * processing; CheckJoiners (ContextJ) is documented as not implemented
     * so it is accepted context-free */
    { ARES_SUCCESS,  "a\xE2\x80\x8C" "b.com", "xn--ab-j1t.com",
      "zwnj nontransitional" },
    /* Blank labels pass through for downstream validation to see */
    { ARES_SUCCESS,  "bücher..de",        "xn--bcher-kva..de",
      "empty interior label preserved" },
    { ARES_SUCCESS,  ".",                 ".",
      "root dot" },
    /* A label reduced to nothing by ignored codepoints (here U+00AD SOFT
     * HYPHEN, in explicit bytes) can never form a valid DNS label and is
     * rejected -- unlike the blank labels present in the input above */
    { ARES_EBADNAME, "a.\xC2\xAD.b",      NULL,
      "label of only ignored codepoints" },
    { ARES_EBADNAME, "\xC2\xAD",          NULL,
      "domain of only ignored codepoints" },
    { ARES_SUCCESS,  NULL, NULL, NULL }
  };
  size_t i;

  for (i=0; tests[i].input != NULL; i++) {
    ares_status_t status;
    char         *encoded = NULL;

    if (verbose) std::cerr << "Testing " << tests[i].descr << std::endl;
    status = ares_idna_encode_domain(tests[i].input, &encoded);
    EXPECT_EQ(tests[i].status, status) << tests[i].descr;
    if (status == ARES_SUCCESS && tests[i].output != NULL) {
      EXPECT_STREQ(tests[i].output, encoded) << tests[i].descr;
    }
    ares_free(encoded);
  }

  /* Empty domain trivially round-trips */
  {
    char *out = NULL;
    EXPECT_EQ(ARES_SUCCESS, ares_idna_encode_domain("", &out));
    EXPECT_STREQ("", out);
    ares_free(out);
  }

  EXPECT_NE(ARES_SUCCESS, ares_idna_encode_domain(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_idna_encode_domain("www.bücher.com", NULL));
}

TEST_F(LibraryTest, IDNAAllocFail) {
  int ii;

  /* Every allocation point in the idna/punycode path must fail cleanly with
   * ARES_ENOMEM (ASAN/LSAN CI verifies no leak at any failure point) */
  for (ii = 1; ii <= 35; ii++) {
    char         *out = NULL;
    ares_status_t status;

    ClearFails();
    SetAllocFail(ii);
    status = ares_idna_encode_domain(
      "B\303\234CHER\343\200\202M\303\234NCHEN.example", &out);
    if (status == ARES_SUCCESS) {
      EXPECT_STREQ("xn--bcher-kva.xn--mnchen-3ya.example", out);
    } else {
      EXPECT_EQ(ARES_ENOMEM, status) << "encode attempt " << ii;
    }
    ares_free(out);
  }

  for (ii = 1; ii <= 35; ii++) {
    char         *out = NULL;
    ares_status_t status;

    ClearFails();
    SetAllocFail(ii);
    status =
      ares_punycode_decode_domain("xn--bcher-kva.xN--mnchen-3ya.example", &out);
    if (status == ARES_SUCCESS) {
      EXPECT_STREQ("b\303\274cher.m\303\274nchen.example", out);
    } else {
      EXPECT_EQ(ARES_ENOMEM, status) << "decode attempt " << ii;
    }
    ares_free(out);
  }
}

/* Structural validation of the generated UTS #46 mapping table.  The
 * generator constructs pool references so they are in bounds by design;
 * this catches any regeneration drift or hand-editing before it can reach
 * the runtime lookup */
TEST_F(LibraryTest, IDNAMapTable) {
  size_t i;

  EXPECT_GT(ares_idnamap_data_len, (size_t)0);
  EXPECT_GT(ares_idnamap_data_pool_len, (size_t)0);

  for (i = 0; i < ares_idnamap_data_len; i++) {
    const ares_idnamap_data_t *e = &ares_idnamap_data[i];

    /* Well-formed range, within unicode, sorted and non-overlapping */
    EXPECT_LE(e->code_min, e->code_max) << "entry " << i;
    EXPECT_LE(e->code_max, (unsigned int)0x10FFFF) << "entry " << i;
    if (i > 0) {
      EXPECT_GT(e->code_min, ares_idnamap_data[i - 1].code_max)
        << "entry " << i;
    }

    switch (e->status) {
      case ARES_IDNAMAP_STATUS_MAPPED:
        /* Pool reference must be in bounds and decode as valid UTF-8 */
        EXPECT_GT((unsigned int)e->map_len, (unsigned int)0) << "entry " << i;
        ASSERT_LE((size_t)e->map_offset + e->map_len,
                  ares_idnamap_data_pool_len)
          << "entry " << i;
        {
          ares_buf_t  *buf = ares_buf_create_const(
            &ares_idnamap_data_pool[e->map_offset], e->map_len);
          unsigned int cp = 0;

          ASSERT_NE(nullptr, buf);
          while (ares_buf_len(buf) > 0) {
            EXPECT_EQ(ARES_SUCCESS, ares_buf_fetch_codepoint(buf, &cp))
              << "entry " << i;
            if (HasFailure()) {
              break;
            }
          }
          ares_buf_destroy(buf);
        }
        break;
      case ARES_IDNAMAP_STATUS_DISALLOWED:
      case ARES_IDNAMAP_STATUS_IGNORED:
        EXPECT_EQ(0, e->map_len) << "entry " << i;
        EXPECT_EQ((unsigned int)0, e->map_offset) << "entry " << i;
        break;
      default:
        ADD_FAILURE() << "entry " << i << " has invalid status "
                      << (int)e->status;
        break;
    }
  }
}

TEST_F(LibraryTest, SysConfigDomainsIDNA) {
  ares_sysconfig_t sysconfig;
  memset(&sysconfig, 0, sizeof(sysconfig));

  /* Mixed list: ascii stays untouched, unicode is converted to punycode,
   * and an unconvertible entry (disallowed emoji) is dropped without
   * affecting the rest */
  ASSERT_EQ(ARES_SUCCESS,
            ares_array_strsplit(
              "first.com bücher.de \xF0\x9F\x98\x80.com münchen.example", " ",
              &sysconfig.domains));
  ASSERT_EQ((size_t)4, ares_array_len(sysconfig.domains));

  EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_domains_idna(&sysconfig));
  ASSERT_EQ((size_t)3, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 0));
  EXPECT_STREQ("xn--bcher-kva.de", ares_array_at_str(sysconfig.domains, 1));
  EXPECT_STREQ("xn--mnchen-3ya.example",
               ares_array_at_str(sysconfig.domains, 2));

  ares_array_destroy(sysconfig.domains);

  /* Unconvertible entries are dropped regardless of position (first and
   * last here, middle above) */
  memset(&sysconfig, 0, sizeof(sysconfig));
  ASSERT_EQ(ARES_SUCCESS,
            ares_array_strsplit(
              "\xF0\x9F\x98\x80.com first.com bücher.de \xF0\x9F\x98\x80.org",
              " ", &sysconfig.domains));
  ASSERT_EQ((size_t)4, ares_array_len(sysconfig.domains));

  EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_domains_idna(&sysconfig));
  ASSERT_EQ((size_t)2, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 0));
  EXPECT_STREQ("xn--bcher-kva.de", ares_array_at_str(sysconfig.domains, 1));

  ares_array_destroy(sysconfig.domains);

  /* If every entry is unconvertible the array itself must be released. */
  memset(&sysconfig, 0, sizeof(sysconfig));
  ASSERT_EQ(ARES_SUCCESS,
            ares_array_strsplit("\xF0\x9F\x98\x80.com \xF0\x9F\x98\x80.de", " ",
                                &sysconfig.domains));
  ASSERT_EQ((size_t)2, ares_array_len(sysconfig.domains));

  EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_domains_idna(&sysconfig));
  EXPECT_EQ((size_t)0, ares_array_len(sysconfig.domains));
  EXPECT_EQ(nullptr, sysconfig.domains);

  /* Empty list is a no-op */
  memset(&sysconfig, 0, sizeof(sysconfig));
  EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_domains_idna(&sysconfig));
  EXPECT_EQ((size_t)0, ares_array_len(sysconfig.domains));

  /* An entry unprintable due to an embedded control byte rather than
   * unicode is unchanged by IDNA encoding (ASCII passes through) and is
   * dropped as unusable.  Built by hand: ares_array_strsplit() itself rejects
   * control bytes, but not every config source goes through it */
  memset(&sysconfig, 0, sizeof(sysconfig));
  ASSERT_EQ(ARES_SUCCESS,
            ares_array_append_str(&sysconfig.domains, "f\x01oo.example.com"));
  ASSERT_EQ(ARES_SUCCESS,
            ares_array_append_str(&sysconfig.domains, "first.com"));

  EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_domains_idna(&sysconfig));
  ASSERT_EQ((size_t)1, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 0));

  ares_array_destroy(sysconfig.domains);

  /* Full resolv.conf line parse path: unicode search values survive line
   * parsing and are converted by the idna pass */
  {
    ares_channel_t *channel = nullptr;
    std::string     line    = "search bücher.de first.com";
    ares_buf_t     *buf     = ares_buf_create_const(
      (const unsigned char *)line.c_str(), line.size());

    ASSERT_NE(nullptr, buf);
    EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

    memset(&sysconfig, 0, sizeof(sysconfig));
    EXPECT_EQ(ARES_SUCCESS,
              ares_sysconfig_parse_resolv_line(channel, &sysconfig, buf));
    ASSERT_EQ((size_t)2, ares_array_len(sysconfig.domains));
    EXPECT_STREQ("bücher.de", ares_array_at_str(sysconfig.domains, 0));
    EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 1));

    EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_domains_idna(&sysconfig));
    ASSERT_EQ((size_t)2, ares_array_len(sysconfig.domains));
    EXPECT_STREQ("xn--bcher-kva.de", ares_array_at_str(sysconfig.domains, 0));
    EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 1));

    ares_array_destroy(sysconfig.domains);
    ares_buf_destroy(buf);
    ares_destroy(channel);
  }
}

TEST_F(LibraryTest, SysConfigDomainsIDNALimit)
{
  /* An invalid entry must not displace the 64th usable domain. */
  ares_sysconfig_t sysconfig = {};
  std::string      domains   = "\xF0\x9F\x98\x80.example";
  for (int i = 0; i < 63; i++) {
    domains += " d" + std::to_string(i) + ".example";
  }
  domains += " bücher.de extra.example";
  ASSERT_EQ(ARES_SUCCESS,
            ares_array_strsplit(domains.c_str(), " ", &sysconfig.domains));
  ASSERT_EQ(66U, ares_array_len(sysconfig.domains));
  EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_domains_idna(&sysconfig));
  EXPECT_EQ(64U, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("d0.example", ares_array_at_str(sysconfig.domains, 0));
  EXPECT_STREQ("d62.example", ares_array_at_str(sysconfig.domains, 62));
  EXPECT_STREQ("xn--bcher-kva.de", ares_array_at_str(sysconfig.domains, 63));
  EXPECT_EQ(nullptr, ares_array_at_str(sysconfig.domains, 64));
  ares_array_destroy(sysconfig.domains);
}

TEST_F(LibraryTest, SysConfigDomainsIDNAAllocFail)
{
  /* Cleanup must also work after dropping and converting earlier entries. */
  for (int i = 1; i <= 64; i++) {
    SCOPED_TRACE(i);
    ares_sysconfig_t sysconfig = {};
    ASSERT_EQ(ARES_SUCCESS,
              ares_array_strsplit(
                "\xF0\x9F\x98\x80.com bücher.de münchen.example last.com", " ",
                &sysconfig.domains));
    SetAllocFail(i);
    ares_status_t status = ares_sysconfig_domains_idna(&sysconfig);
    ClearFails();
    if (status == ARES_SUCCESS) {
      EXPECT_GT(i, 1);
      EXPECT_EQ(3U, ares_array_len(sysconfig.domains));
      EXPECT_STREQ("last.com", ares_array_at_str(sysconfig.domains, 2));
    } else {
      EXPECT_EQ(ARES_ENOMEM, status);
    }
    ares_array_destroy(sysconfig.domains);
    if (status == ARES_SUCCESS) {
      return;
    }
  }
  FAIL() << "IDNA conversion never succeeded";
}

#  ifdef USE_WINSOCK
/* Redirects HKEY_LOCAL_MACHINE for this process to an empty volatile key, so
 * a test controls the registry configuration the library reads without
 * needing administrator rights or touching the machine configuration. */
class RegistryOverride {
public:
  RegistryOverride()
    : root_(NULL), params_(NULL),
      path_("Software\\c-ares-test-" + std::to_string(GetCurrentProcessId()))
  {
    EXPECT_EQ(ERROR_SUCCESS,
              RegCreateKeyExA(HKEY_CURRENT_USER, path_.c_str(), 0, NULL,
                              REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &root_,
                              NULL));
    EXPECT_EQ(ERROR_SUCCESS,
              RegCreateKeyExA(root_, WIN_NS_NT_KEY, 0, NULL,
                              REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL,
                              &params_, NULL));
    EXPECT_EQ(ERROR_SUCCESS, RegOverridePredefKey(HKEY_LOCAL_MACHINE, root_));
  }

  ~RegistryOverride()
  {
    EXPECT_EQ(ERROR_SUCCESS, RegOverridePredefKey(HKEY_LOCAL_MACHINE, NULL));
    RegCloseKey(params_);
    RegCloseKey(root_);

    /* RegDeleteTreeA() needs Windows Vista, so delete each level in turn */
    std::string key = path_ + "\\" + WIN_NS_NT_KEY;
    while (key.size() >= path_.size()) {
      EXPECT_EQ(ERROR_SUCCESS, RegDeleteKeyA(HKEY_CURRENT_USER, key.c_str()));
      key.resize(key.rfind('\\'));
    }
  }

  /* Store the first size bytes of data as the search list. */
  void SetSearchList(DWORD type, const void *data, size_t size)
  {
    EXPECT_EQ(ERROR_SUCCESS, RegSetValueExW(params_, L"SearchList", 0, type,
                                            (const BYTE *)data, (DWORD)size));
  }

private:
  HKEY        root_;
  HKEY        params_;
  std::string path_;
};

class SysConfigWindowsTest : public DefaultChannelTest {
public:
  /* The search domains the library reads from the registry, comma joined. */
  std::string SearchDomains()
  {
    ares_sysconfig_t sysconfig;
    std::string      out;
    size_t           i;

    memset(&sysconfig, 0, sizeof(sysconfig));
    EXPECT_EQ(ARES_SUCCESS, ares_init_sysconfig_windows(channel_, &sysconfig));
    for (i = 0; i < ares_array_len(sysconfig.domains); i++) {
      if (i != 0) {
        out += ",";
      }
      out += ares_array_at_str(sysconfig.domains, i);
    }
    ares_llist_destroy(sysconfig.sconfig);
    ares_array_destroy(sysconfig.domains);
    return out;
  }

  /* The DNS servers the library finds on the adapters of this machine.  The
   * allocation number alloc_fail fails while it reads them, 0 for none. */
  std::vector<std::string> Servers(int alloc_fail, ares_status_t *status)
  {
    std::vector<std::string> out;
    ares_sysconfig_t         sysconfig;

    memset(&sysconfig, 0, sizeof(sysconfig));
    if (alloc_fail > 0) {
      SetAllocFail(alloc_fail);
    }
    *status = ares_init_sysconfig_windows(channel_, &sysconfig);
    ClearFails();

    if (ares_llist_len(sysconfig.sconfig) > 0) {
      std::string csv;
      size_t      start = 0;
      char       *str;

      EXPECT_EQ(ARES_SUCCESS,
                ares_servers_update(channel_, sysconfig.sconfig, ARES_FALSE));
      str = ares_get_servers_csv(channel_);
      csv = std::string(str) + ",";
      ares_free_string(str);
      while (start < csv.size()) {
        size_t end = csv.find(',', start);
        out.push_back(csv.substr(start, end - start));
        start = end + 1;
      }
    }

    ares_llist_destroy(sysconfig.sconfig);
    ares_array_destroy(sysconfig.domains);
    return out;
  }
};

TEST_F(SysConfigWindowsTest, SearchListString)
{
  static const WCHAR list[] = L"first.com,second.com";
  RegistryOverride   registry;

  EXPECT_EQ("", SearchDomains());

  registry.SetSearchList(REG_SZ, list, sizeof(list));
  EXPECT_EQ("first.com,second.com", SearchDomains());

  registry.SetSearchList(REG_EXPAND_SZ, list, sizeof(list));
  EXPECT_EQ("first.com,second.com", SearchDomains());

  /* The registry does not require the terminator to be stored.
   * RegSetValueExW() adds it when it directly follows the data, so pass data
   * that something else follows. */
  registry.SetSearchList(REG_SZ, L"first.com,second.comX",
                         sizeof(list) - sizeof(WCHAR));
  EXPECT_EQ("first.com,second.com", SearchDomains());

  /* Only a terminator is an empty string. */
  registry.SetSearchList(REG_SZ, L"", sizeof(WCHAR));
  EXPECT_EQ("", SearchDomains());

  /* One character without a terminator has the same size, but is a string. */
  registry.SetSearchList(REG_SZ, L"xy", sizeof(WCHAR));
  EXPECT_EQ("x", SearchDomains());
}

TEST_F(SysConfigWindowsTest, SearchListPartialCharacter)
{
  /* A string value may hold any number of bytes.  When half a character is
   * left at the end there may be no terminator at a character boundary, so the
   * value must be converted by length: the characters that are complete, and
   * nothing past them. */
  static const WCHAR list[] = L"first.comX";
  RegistryOverride   registry;

  registry.SetSearchList(REG_SZ, list, 9 * sizeof(WCHAR) + 1);
  EXPECT_EQ("first.com", SearchDomains());

  registry.SetSearchList(REG_SZ, list, 1);
  EXPECT_EQ("", SearchDomains());
}

TEST_F(SysConfigWindowsTest, SearchListNotAString)
{
  static const WCHAR list[]  = L"first.com";
  static const DWORD types[] = { REG_NONE, REG_BINARY, REG_DWORD, REG_MULTI_SZ,
                                 REG_QWORD };
  RegistryOverride   registry;

  for (size_t i = 0; i < sizeof(types) / sizeof(*types); i++) {
    SCOPED_TRACE(types[i]);
    registry.SetSearchList(types[i], list, sizeof(list));
    EXPECT_EQ("", SearchDomains());
  }
}

/* When there is no memory for a DNS server it is left out, or reading them
 * fails.  Nothing that isn't one of the servers can come back. */
TEST_F(SysConfigWindowsTest, ServersAllocFail)
{
  RegistryOverride               registry;
  ares_status_t                  status;
  const std::vector<std::string> all = Servers(0, &status);

  EXPECT_EQ(ARES_SUCCESS, status);

  for (int i = 1; i <= 64; i++) {
    SCOPED_TRACE(i);
    const std::vector<std::string> found = Servers(i, &status);

    EXPECT_TRUE(status == ARES_SUCCESS || status == ARES_ENOMEM);
    EXPECT_LE(found.size(), all.size());
    for (const std::string &server : found) {
      EXPECT_NE(all.end(), std::find(all.begin(), all.end(), server)) << server;
    }
  }

  EXPECT_EQ(all, Servers(0, &status));
  EXPECT_EQ(ARES_SUCCESS, status);
}
#  endif

TEST_F(LibraryTest, SysConfigEmptySearchValue)
{
  /* An empty, delimiter only or invalid search value holds no domain.  That is
   * not an allocation failure: ares_init_by_sysconfig() abandons the whole
   * system configuration on any error from the environment step and the
   * channel silently ends up with the loopback fallback server. */
  static const char *values[] = { "", " ", ",", " ,\t ", "\xff\xfe", "a\x01b" };
  ares_sysconfig_t   sysconfig;
  size_t             i;

  for (i = 0; i < sizeof(values) / sizeof(*values); i++) {
    SCOPED_TRACE(i);
    memset(&sysconfig, 0, sizeof(sysconfig));
    /* Stands in for configuration gathered from the system before this */
    sysconfig.timeout_ms = 1234;
    sysconfig.ndots      = 5;

    EnvValue v1("LOCALDOMAIN", values[i]);
    EnvValue v2("RES_OPTIONS", "options ndots:9");
    EXPECT_EQ(ARES_SUCCESS, ares_init_by_environment(&sysconfig));
    EXPECT_EQ(nullptr, sysconfig.domains);
    EXPECT_EQ((size_t)0, ares_array_len(sysconfig.domains));
    /* The rest of the environment was still read, the rest left alone */
    EXPECT_EQ((size_t)9, sysconfig.ndots);
    EXPECT_EQ((size_t)1234, sysconfig.timeout_ms);
    ares_array_destroy(sysconfig.domains);
  }

  /* A real allocation failure anywhere in the environment step is still
   * reported.  The first four allocations are the copy of LOCALDOMAIN, the
   * split buffer, the token array and the first token. */
  EnvValue v1("LOCALDOMAIN", "example.com");
  EnvValue v2("RES_OPTIONS", "options ndots:9");
  for (i = 1; i <= 4; i++) {
    SCOPED_TRACE(i);
    memset(&sysconfig, 0, sizeof(sysconfig));
    SetAllocFail((int)i);
    EXPECT_EQ(ARES_ENOMEM, ares_init_by_environment(&sysconfig));
    ClearFails();
    ares_array_destroy(sysconfig.domains);
  }
}

TEST_F(LibraryTest, SysConfigEmptyResOptions)
{
  /* An empty or blank options value holds no option.  The empty string used
   * to be reported as ARES_ENOMEM, which makes ares_init_by_sysconfig()
   * abandon the whole system configuration. */
  static const char *values[] = { "", " ", "\t", " \t " };
  ares_sysconfig_t   sysconfig;
  size_t             i;

  for (i = 0; i < sizeof(values) / sizeof(*values); i++) {
    SCOPED_TRACE(i);
    memset(&sysconfig, 0, sizeof(sysconfig));
    /* Stands in for configuration gathered from the system before this */
    sysconfig.ndots = 5;

    EXPECT_EQ(ARES_SUCCESS, ares_sysconfig_set_options(&sysconfig, values[i]));
    EXPECT_EQ((size_t)5, sysconfig.ndots);

    EnvValue v1("LOCALDOMAIN", "example.com");
    EnvValue v2("RES_OPTIONS", values[i]);
    EXPECT_EQ(ARES_SUCCESS, ares_init_by_environment(&sysconfig));
    EXPECT_EQ((size_t)1, ares_array_len(sysconfig.domains));
    EXPECT_EQ((size_t)5, sysconfig.ndots);
    ares_array_destroy(sysconfig.domains);
  }

  /* A real allocation failure is still reported: the first allocation is the
   * buffer wrapping the options string. */
  memset(&sysconfig, 0, sizeof(sysconfig));
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_sysconfig_set_options(&sysconfig, "ndots:3"));
  ClearFails();
}

TEST_F(LibraryTest, SysConfigAppendEmptyServerString)
{
  ares_channel_t *channel = nullptr;
  ares_llist_t   *slist   = nullptr;

  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));

  /* An empty server string holds no entries in either mode. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_sconfig_append_fromstr(channel, &slist, "", ARES_FALSE));
  EXPECT_EQ(nullptr, slist);
  EXPECT_EQ(ARES_SUCCESS,
            ares_sconfig_append_fromstr(channel, &slist, "", ARES_TRUE));
  EXPECT_EQ(nullptr, slist);

  /* A real allocation failure is still reported. */
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM,
            ares_sconfig_append_fromstr(channel, &slist, "1.2.3.4", ARES_TRUE));
  ClearFails();
  EXPECT_EQ(nullptr, slist);

  ares_destroy(channel);
}

TEST_F(LibraryTest, SysConfigResolvEmptySearch)
{
  /* The same for a resolv.conf "search" or "domain" line: the rest of the
   * file used to be dropped, including the nameserver parsed before it. */
  const char       resolvconf[] = "nameserver 1.2.3.4\n"
                                  "search first.com\n"
                                  "search ,\n"
                                  "domain ,\n"
                                  "options ndots:5\n";
  ares_sysconfig_t sysconfig;
  ares_channel_t  *channel = nullptr;
  ares_buf_t      *buf;

  memset(&sysconfig, 0, sizeof(sysconfig));
  buf = ares_buf_create_const((const unsigned char *)resolvconf,
                              sizeof(resolvconf) - 1);
  ASSERT_NE(nullptr, buf);
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(ARES_SUCCESS,
            ares_sysconfig_process_buf(channel, &sysconfig, buf,
                                       ares_sysconfig_parse_resolv_line));
  EXPECT_EQ((size_t)1, ares_llist_len(sysconfig.sconfig));
  EXPECT_EQ((size_t)0, ares_array_len(sysconfig.domains));
  EXPECT_EQ(nullptr, sysconfig.domains);
  EXPECT_EQ((size_t)5, sysconfig.ndots);

  ares_llist_destroy(sysconfig.sconfig);
  ares_array_destroy(sysconfig.domains);
  ares_buf_destroy(buf);
  ares_destroy(channel);
}

/* Parse resolv.conf contents and return the search domains, comma separated */
static std::string ResolvConfDomains(ares_channel_t *channel,
                                     const char     *resolvconf)
{
  ares_sysconfig_t sysconfig;
  ares_buf_t      *buf;
  std::string      domains;
  size_t           i;

  memset(&sysconfig, 0, sizeof(sysconfig));
  buf = ares_buf_create_const((const unsigned char *)resolvconf,
                              ares_strlen(resolvconf));
  if (buf == NULL) {
    return "ENOMEM";
  }

  if (ares_sysconfig_process_buf(channel, &sysconfig, buf,
                                 ares_sysconfig_parse_resolv_line) !=
      ARES_SUCCESS) {
    domains = "ERROR";
  } else {
    for (i = 0; i < ares_array_len(sysconfig.domains); i++) {
      if (i != 0) {
        domains += ",";
      }
      domains += ares_array_at_str(sysconfig.domains, i);
    }
  }

  ares_llist_destroy(sysconfig.sconfig);
  ares_array_destroy(sysconfig.domains);
  ares_buf_destroy(buf);
  return domains;
}

TEST_F(LibraryTest, SysConfigResolvDomainSearchLastWins)
{
  /* resolv.conf(5): "domain" is an obsolete name for "search" that takes a
   * single entry, and when the keywords appear more than once the last
   * instance wins.  glibc, musl and the BSD resolvers all behave this way.
   * cloud-init, for one, writes a "search" line followed by a "domain"
   * line. */
  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ("example.com", ResolvConfDomains(
                             channel, "nameserver 192.0.2.1\n"
                                      "search foo.example.com bar.example.com\n"
                                      "domain example.com\n"));
  EXPECT_EQ("foo.example.com,bar.example.com",
            ResolvConfDomains(channel,
                              "domain example.com\n"
                              "search foo.example.com bar.example.com\n"));
  EXPECT_EQ("second.com", ResolvConfDomains(channel, "domain first.com\n"
                                                     "domain second.com\n"));
  EXPECT_EQ("sixth.com",
            ResolvConfDomains(channel, "search first.com\n"
                                       "domain second.com third.com\n"
                                       "search fourth.com fifth.com\n"
                                       "domain sixth.com\n"));

  ares_destroy(channel);
}

TEST_F(LibraryTest, SysConfigResolvInlineComments)
{
  const char resolvconf[] = "nameserver 1.2.3.4 # managed nameserver\n"
                            "nameserver 2.3.4.5 ; managed nameserver\n"
                            "search first.com second.com # ignored.example\n"
                            "lookup bind ; file\n"
                            "options ndots:5 ; ndots:9\n";
  ares_sysconfig_t sysconfig;
  ares_channel_t  *channel = nullptr;
  ares_buf_t      *buf;

  memset(&sysconfig, 0, sizeof(sysconfig));
  buf = ares_buf_create_const((const unsigned char *)resolvconf,
                              sizeof(resolvconf) - 1);
  ASSERT_NE(nullptr, buf);
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(ARES_SUCCESS,
            ares_sysconfig_process_buf(channel, &sysconfig, buf,
                                       ares_sysconfig_parse_resolv_line));
  EXPECT_EQ((size_t)2, ares_llist_len(sysconfig.sconfig));
  ASSERT_EQ((size_t)2, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 0));
  EXPECT_STREQ("second.com", ares_array_at_str(sysconfig.domains, 1));
  EXPECT_STREQ("b", sysconfig.lookups);
  EXPECT_EQ((size_t)5, sysconfig.ndots);

  ares_llist_destroy(sysconfig.sconfig);
  ares_array_destroy(sysconfig.domains);
  ares_free(sysconfig.sortlist);
  ares_free(sysconfig.lookups);
  ares_buf_destroy(buf);
  ares_destroy(channel);
}

TEST_F(LibraryTest, SysConfigResolvDuplicateLookupDomain)
{
  /* Repeated lookup sources keep only their first position, and the
   * obsolete "domain" keyword keeps only its first entry. */
  const char       resolvconf[] = "nameserver 1.2.3.4\n"
                                  "lookup file bind files dns local resolv\n"
                                  "domain first.com second.com third.com\n";
  ares_sysconfig_t sysconfig;
  ares_channel_t  *channel = nullptr;
  ares_buf_t      *buf;

  memset(&sysconfig, 0, sizeof(sysconfig));
  buf = ares_buf_create_const((const unsigned char *)resolvconf,
                              sizeof(resolvconf) - 1);
  ASSERT_NE(nullptr, buf);
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(ARES_SUCCESS,
            ares_sysconfig_process_buf(channel, &sysconfig, buf,
                                       ares_sysconfig_parse_resolv_line));
  EXPECT_EQ((size_t)1, ares_llist_len(sysconfig.sconfig));
  EXPECT_STREQ("fb", sysconfig.lookups);
  ASSERT_EQ((size_t)1, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 0));

  /* The same through the shared helper used by the other domain tests */
  EXPECT_EQ("first.com",
            ResolvConfDomains(channel, "domain first.com second.com\n"));

  ares_llist_destroy(sysconfig.sconfig);
  ares_array_destroy(sysconfig.domains);
  ares_free(sysconfig.sortlist);
  ares_free(sysconfig.lookups);
  ares_buf_destroy(buf);
  ares_destroy(channel);
}

TEST_F(LibraryTest, SysConfigResolvTabs)
{
  /* resolv.conf(5) separates values with spaces or tabs.  Any other control
   * character still causes the line to be ignored. */
  const char       resolvconf[] = "nameserver 1.2.3.4\t# managed nameserver\n"
                                  "nameserver\t# no value\n"
                                  "nameserver 2.3.4.5\x01\n"
                                  "search first.com\tsecond.com\n"
                                  "lookup bind\tfile\n"
                                  "options ndots:5\ttimeout:3\n"
                                  "sortlist 130.155.160.0/255.255.240.0\t"
                                  "130.155.0.0\n";
  ares_sysconfig_t sysconfig;
  ares_channel_t  *channel = nullptr;
  ares_buf_t      *buf;

  memset(&sysconfig, 0, sizeof(sysconfig));
  buf = ares_buf_create_const((const unsigned char *)resolvconf,
                              sizeof(resolvconf) - 1);
  ASSERT_NE(nullptr, buf);
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(ARES_SUCCESS,
            ares_sysconfig_process_buf(channel, &sysconfig, buf,
                                       ares_sysconfig_parse_resolv_line));
  EXPECT_EQ((size_t)1, ares_llist_len(sysconfig.sconfig));
  ASSERT_EQ((size_t)2, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("first.com", ares_array_at_str(sysconfig.domains, 0));
  EXPECT_STREQ("second.com", ares_array_at_str(sysconfig.domains, 1));
  EXPECT_STREQ("bf", sysconfig.lookups);
  EXPECT_EQ((size_t)5, sysconfig.ndots);
  EXPECT_EQ(3000U, sysconfig.timeout_ms);
  EXPECT_EQ((size_t)2, sysconfig.nsortlist);

  ares_llist_destroy(sysconfig.sconfig);
  ares_array_destroy(sysconfig.domains);
  ares_free(sysconfig.sortlist);
  ares_free(sysconfig.lookups);
  ares_buf_destroy(buf);
  ares_destroy(channel);
}

TEST_F(LibraryTest, SysConfigOptionsNdotsMissingValue) {
  ares_sysconfig_t sysconfig;

  /* Missing value for ndots must be ignored rather than treated as 0. */
  memset(&sysconfig, 0, sizeof(sysconfig));
  EXPECT_EQ(ARES_SUCCESS,
            ares_sysconfig_set_options(&sysconfig, "ndots:5 ndots"));
  EXPECT_EQ((size_t)5, sysconfig.ndots);

  memset(&sysconfig, 0, sizeof(sysconfig));
  EXPECT_EQ(ARES_SUCCESS,
            ares_sysconfig_set_options(&sysconfig, "ndots:5 ndots:"));
  EXPECT_EQ((size_t)5, sysconfig.ndots);

  /* Explicit ndots:0 must still be applied. */
  memset(&sysconfig, 0, sizeof(sysconfig));
  EXPECT_EQ(ARES_SUCCESS,
            ares_sysconfig_set_options(&sysconfig, "ndots:5 ndots:0"));
  EXPECT_EQ((size_t)0, sysconfig.ndots);
}

TEST_F(LibraryTest, BufCharset) {
  struct {
    ares_bool_t ascii_ok;
    ares_bool_t utf8_ok;
    const char *data;
    const char *descr;
  } tests[] = {
    { ARES_TRUE,  ARES_TRUE,  "plain ascii",         "printable ascii"     },
    { ARES_FALSE, ARES_TRUE,  "b\xC3\xBC" "cher",    "2-byte utf8"         },
    { ARES_FALSE, ARES_TRUE,  "b\xE4\xBE\x8B",       "3-byte utf8"         },
    { ARES_FALSE, ARES_TRUE,  "b\xF0\x9F\x98\x80",   "4-byte utf8"         },
    { ARES_FALSE, ARES_FALSE, "b\xC3",               "truncated sequence"  },
    { ARES_FALSE, ARES_FALSE, "b\xC3\x28",           "bad continuation"    },
    { ARES_FALSE, ARES_FALSE, "b\xC0\xAF",           "overlong encoding"   },
    { ARES_FALSE, ARES_FALSE, "b\xED\xA0\x80",       "surrogate half"      },
    { ARES_FALSE, ARES_FALSE, "b\xFF",               "invalid lead byte"   },
    { ARES_FALSE, ARES_FALSE, "b\x01",               "non-printable ascii" },
    { ARES_FALSE, ARES_FALSE, "b\x7F",               "ascii del"           },
    { ARES_FALSE, ARES_FALSE, NULL, NULL }
  };
  size_t i;
  size_t c;

  for (i = 0; tests[i].data != NULL; i++) {
    for (c = 0; c < 2; c++) {
      ares_buf_charset_t charset =
        (c == 0) ? ARES_BUF_CHARSET_ASCII : ARES_BUF_CHARSET_UTF8;
      ares_bool_t   expect_ok = (c == 0) ? tests[i].ascii_ok : tests[i].utf8_ok;
      size_t        data_len  = strlen(tests[i].data);
      ares_buf_t   *buf;
      char          strbuf[64];
      char         *str = NULL;
      ares_status_t status;

      if (verbose) std::cerr << "Testing " << tests[i].descr
                             << " charset " << (int)charset << std::endl;

      /* ares_buf_fetch_str_dup() */
      buf = ares_buf_create_const((const unsigned char *)tests[i].data,
                                  data_len);
      ASSERT_NE(nullptr, buf);
      status = ares_buf_fetch_str_dup(buf, data_len, &str, charset);
      EXPECT_EQ(expect_ok ? ARES_TRUE : ARES_FALSE,
                (status == ARES_SUCCESS) ? ARES_TRUE : ARES_FALSE)
        << tests[i].descr << " fetch_str_dup charset " << (int)charset;
      if (status == ARES_SUCCESS) {
        EXPECT_STREQ(tests[i].data, str);
      } else {
        EXPECT_EQ(ARES_EBADSTR, status)
          << tests[i].descr << " fetch_str_dup charset " << (int)charset;
      }
      ares_free(str);
      str = NULL;
      ares_buf_destroy(buf);

      /* ares_buf_tag_fetch_string() and ares_buf_tag_fetch_strdup() */
      buf = ares_buf_create_const((const unsigned char *)tests[i].data,
                                  data_len);
      ASSERT_NE(nullptr, buf);
      ares_buf_tag(buf);
      ares_buf_consume(buf, data_len);

      status = ares_buf_tag_fetch_string(buf, strbuf, sizeof(strbuf), charset);
      EXPECT_EQ(expect_ok ? ARES_TRUE : ARES_FALSE,
                (status == ARES_SUCCESS) ? ARES_TRUE : ARES_FALSE)
        << tests[i].descr << " tag_fetch_string charset " << (int)charset;
      if (status == ARES_SUCCESS) {
        EXPECT_STREQ(tests[i].data, strbuf);
      } else {
        EXPECT_EQ(ARES_EBADSTR, status)
          << tests[i].descr << " tag_fetch_string charset " << (int)charset;
      }

      status = ares_buf_tag_fetch_strdup(buf, &str, charset);
      EXPECT_EQ(expect_ok ? ARES_TRUE : ARES_FALSE,
                (status == ARES_SUCCESS) ? ARES_TRUE : ARES_FALSE)
        << tests[i].descr << " tag_fetch_strdup charset " << (int)charset;
      if (status == ARES_SUCCESS) {
        EXPECT_STREQ(tests[i].data, str);
      } else {
        EXPECT_EQ(ARES_EBADSTR, status)
          << tests[i].descr << " tag_fetch_strdup charset " << (int)charset;
      }
      ares_free(str);
      str = NULL;
      ares_buf_destroy(buf);
    }
  }
}

TEST_F(LibraryTest, BufPeekEqual)
{
  ares_buf_t *a     = ares_buf_create();
  ares_buf_t *b     = ares_buf_create();
  ares_buf_t *empty = ares_buf_create();
  ares_buf_t *c     = NULL;
  ASSERT_NE(nullptr, a);
  ASSERT_NE(nullptr, b);
  ASSERT_NE(nullptr, empty);

  /* Both empty */
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(a, b));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(a, a));

  /* NULL handling */
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(a, NULL));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(NULL, a));

  /* Equal */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(a, "example"));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(b, "example"));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(a, b));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(b, a));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(a, a));

  /* One empty, one not */
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(a, empty));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(empty, a));

  /* Different length: a is a prefix of b */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(b, "s"));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(a, b));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(b, a));

  /* Same length, different content; also case-sensitive */
  c = ares_buf_create_const((const unsigned char *)"EXAMPLE", 7);
  ASSERT_NE(nullptr, c);
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(a, c));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal_ci(a, c));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal_ci(b, c));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal_ci(a, empty));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal_ci(empty, empty));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal_ci(a, NULL));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal_ci(NULL, a));

  /* Only unconsumed data is compared: "examples" with 2 bytes consumed equals
   * a fresh "amples" */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(b, 2));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(empty, "amples"));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(b, empty));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(empty, 6));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(b, empty));

  /* Partially consumed on both sides, and position/tag are unchanged */
  ares_buf_tag(b);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(a, 2));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(c, 2));
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(a, c)); /* "ample" vs "AMPLE" */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(b, 1));  /* "mples" */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(a, 1));  /* "mple" */
  EXPECT_EQ(ARES_FALSE, ares_buf_peek_equal(a, b));
  EXPECT_EQ((size_t)1, ares_buf_tag_length(b));
  EXPECT_EQ((size_t)5, ares_buf_len(b));

  /* Fully consumed buffers compare equal to each other and to empty ones */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(a, ares_buf_len(a)));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(c, ares_buf_len(c)));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(a, c));
  EXPECT_EQ(ARES_TRUE, ares_buf_peek_equal(a, empty));

  ares_buf_destroy(a);
  ares_buf_destroy(b);
  ares_buf_destroy(c);
  ares_buf_destroy(empty);
}

TEST_F(LibraryTest, BufBeginsWithCi)
{
  static const char * const prefixes[] = { "xn--", "XN--", "Xn--", "xN--" };
  ares_buf_t               *buf        = ares_buf_create();
  ares_buf_t               *empty      = ares_buf_create();
  size_t                    i;
  ASSERT_NE(nullptr, buf);
  ASSERT_NE(nullptr, empty);

  /* NULL and zero-length handling */
  EXPECT_EQ(ARES_FALSE, ares_buf_begins_with_ci(NULL, NULL, 0));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(NULL, (const unsigned char *)"xn--", 4));
  EXPECT_EQ(ARES_FALSE, ares_buf_begins_with_ci(buf, NULL, 4));

  /* An empty buffer begins with nothing */
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(empty, (const unsigned char *)"xn--", 4));

  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, "..Xn--Fsq.COM"));
  EXPECT_EQ(ARES_FALSE, ares_buf_begins_with_ci(buf, NULL, 0));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"", 0));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"..", 0));

  /* Compared from the current position, not from the start of the data */
  EXPECT_EQ(ARES_TRUE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"..xn--", 6));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"xn--", 4));
  ares_buf_tag(buf);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(buf, 2));

  /* Every case combination matches; only the same case matches the
   * case-sensitive variant */
  for (i = 0; i < sizeof(prefixes) / sizeof(*prefixes); i++) {
    const unsigned char *prefix = (const unsigned char *)prefixes[i];
    EXPECT_EQ(ARES_TRUE, ares_buf_begins_with_ci(buf, prefix, 4))
      << prefixes[i];
    EXPECT_EQ(i == 2 ? ARES_TRUE : ARES_FALSE,
              ares_buf_begins_with(buf, prefix, 4))
      << prefixes[i];
  }

  /* A mismatch at the first, a middle, and the last byte */
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"yn--", 4));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"xm--", 4));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"xn-_", 4));

  /* The whole of the remaining data matches, one byte more does not */
  EXPECT_EQ(ARES_TRUE, ares_buf_begins_with_ci(
                         buf, (const unsigned char *)"XN--FSQ.com", 11));
  EXPECT_EQ(ARES_FALSE, ares_buf_begins_with_ci(
                          buf, (const unsigned char *)"XN--FSQ.com.", 12));

  /* The position and the tag are unchanged */
  EXPECT_EQ((size_t)11, ares_buf_len(buf));
  EXPECT_EQ((size_t)2, ares_buf_tag_length(buf));

  /* Only ASCII letters fold.  '@' and '`', and '[' and '{', differ by the
   * same 0x20 as 'A' and 'a' but are not letters, and bytes with the high
   * bit set (here UTF-8 for U+00DC and U+00FC) must match exactly. */
  ares_buf_destroy(buf);
  buf = ares_buf_create_const((const unsigned char *)"@[z\303\234", 5);
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_TRUE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"@[Z", 3));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"`[Z", 3));
  EXPECT_EQ(ARES_FALSE,
            ares_buf_begins_with_ci(buf, (const unsigned char *)"@{Z", 3));
  EXPECT_EQ(ARES_TRUE, ares_buf_begins_with_ci(
                         buf, (const unsigned char *)"@[Z\303\234", 5));
  EXPECT_EQ(ARES_FALSE, ares_buf_begins_with_ci(
                          buf, (const unsigned char *)"@[Z\303\274", 5));

  ares_buf_destroy(buf);
  ares_buf_destroy(empty);
}

TEST_F(LibraryTest, BufTagFetchIntoBuf)
{
  ares_buf_t          *src  = ares_buf_create();
  ares_buf_t          *dest = ares_buf_create();
  ares_buf_t          *none = ares_buf_create();
  const unsigned char *ptr;
  size_t               len = 0;
  ASSERT_NE(nullptr, src);
  ASSERT_NE(nullptr, dest);
  ASSERT_NE(nullptr, none);

  /* NULL arguments */
  EXPECT_EQ(ARES_EFORMERR, ares_buf_tag_fetch_into_buf(NULL, dest));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_tag_fetch_into_buf(src, NULL));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_tag_fetch_into_buf(NULL, NULL));

  /* No tag set */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(src, "hello world"));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_tag_fetch_into_buf(src, dest));
  EXPECT_EQ((size_t)0, ares_buf_len(dest));

  /* Empty range, including on a buffer that has never held data */
  ares_buf_tag(none);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_tag_fetch_into_buf(none, dest));
  EXPECT_EQ((size_t)0, ares_buf_len(dest));
  ares_buf_tag(src);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_tag_fetch_into_buf(src, dest));
  EXPECT_EQ((size_t)0, ares_buf_len(dest));

  /* Source and destination must differ */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(src, 5));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_tag_fetch_into_buf(src, src));

  /* Normal range: "hello" */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_tag_fetch_into_buf(src, dest));
  ptr = ares_buf_peek(dest, &len);
  ASSERT_EQ((size_t)5, len);
  EXPECT_EQ(0, memcmp(ptr, "hello", 5));

  /* Source position and tag are unchanged */
  EXPECT_EQ((size_t)6, ares_buf_len(src));
  EXPECT_EQ((size_t)5, ares_buf_tag_length(src));

  /* Appends after existing data in the destination, and the tag is still
   * usable afterwards */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(src, 6));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_tag_fetch_into_buf(src, dest));
  ptr = ares_buf_peek(dest, &len);
  ASSERT_EQ((size_t)16, len);
  EXPECT_EQ(0, memcmp(ptr, "hellohello world", 16));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_tag_rollback(src));
  EXPECT_EQ((size_t)11, ares_buf_len(src));

  /* A tag that isn't at the start of the buffer: consume "hel", tag, consume
   * "lo w", and exactly "lo w" must be appended */
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(src, 3));
  ares_buf_tag(src);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_consume(src, 4));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_truncate(dest, 0));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_tag_fetch_into_buf(src, dest));
  ptr = ares_buf_peek(dest, &len);
  ASSERT_EQ((size_t)4, len);
  EXPECT_EQ(0, memcmp(ptr, "lo w", 4));

  ares_buf_destroy(src);
  ares_buf_destroy(dest);
  ares_buf_destroy(none);
}

/* Truncation counts from the first unconsumed byte. */
TEST_F(LibraryTest, BufTruncate)
{
  ares_buf_t *buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_EFORMERR, ares_buf_truncate(nullptr, 0));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_truncate(buf, 0));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, "abcd"));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, 1));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_truncate(buf, 3));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_truncate(buf, 2));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_truncate(buf, 3));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_truncate(buf, SIZE_MAX));
  EXPECT_EQ(1U, ares_buf_get_position(buf));
  EXPECT_EQ(2U, ares_buf_len(buf));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append_byte(buf, 'e'));
  size_t               len  = 0;
  const unsigned char *data = ares_buf_peek(buf, &len);
  ASSERT_EQ(3U, len);
  EXPECT_EQ(0, memcmp(data, "bce", len));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_truncate(buf, 0));
  EXPECT_EQ(0U, ares_buf_len(buf));
  EXPECT_EQ(1U, ares_buf_get_position(buf));
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, BufBackfillBE16Length)
{
  const unsigned char bytes[]    = { 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3 };
  const unsigned char expected[] = { 0xaa, 0xbb, 0, 3, 1, 2, 3 };
  ares_buf_t         *buf        = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_EFORMERR, ares_buf_backfill_be16_length(nullptr, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_backfill_be16_length(buf, 0));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append(buf, bytes, sizeof(bytes)));
  ares_buf_tag(buf);
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, 1));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_backfill_be16_length(buf, SIZE_MAX));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_backfill_be16_length(buf, 5));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_backfill_be16_length(buf, 1));
  EXPECT_EQ(1U, ares_buf_get_position(buf));
  EXPECT_EQ(6U, ares_buf_len(buf));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_tag_rollback(buf));
  size_t               len  = 0;
  const unsigned char *data = ares_buf_peek(buf, &len);
  ASSERT_EQ(sizeof(expected), len);
  EXPECT_EQ(0, memcmp(data, expected, len));
  ares_buf_destroy(buf);

  buf = ares_buf_create_const(bytes, sizeof(bytes));
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_EFORMERR, ares_buf_backfill_be16_length(buf, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_truncate(buf, 1));
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, BufBackfillBE16LengthLimits)
{
  ares_buf_t *buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append_be16(buf, 0xabcd));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_backfill_be16_length(buf, 0));
  size_t               len  = 0;
  const unsigned char *data = ares_buf_peek(buf, &len);
  ASSERT_EQ(2U, len);
  EXPECT_EQ(0, data[0]);
  EXPECT_EQ(0, data[1]);

  std::vector<unsigned char> payload(65535, 0xab);
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append(buf, payload.data(), payload.size()));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_backfill_be16_length(buf, 0));
  data = ares_buf_peek(buf, &len);
  ASSERT_EQ(65537U, len);
  EXPECT_EQ(0xff, data[0]);
  EXPECT_EQ(0xff, data[1]);

  ASSERT_EQ(ARES_SUCCESS, ares_buf_append_byte(buf, 0xcd));
  EXPECT_EQ(ARES_EBADQUERY, ares_buf_backfill_be16_length(buf, 0));
  data = ares_buf_peek(buf, &len);
  ASSERT_EQ(65538U, len);
  EXPECT_EQ(0xff, data[0]);
  EXPECT_EQ(0xff, data[1]);
  EXPECT_EQ(0, memcmp(data + 2, payload.data(), payload.size()));
  EXPECT_EQ(0xcd, data[len - 1]);
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, BufCodepoint) {
  /* Encode boundaries for each UTF-8 sequence length, plus invalid scalar
   * values, verified byte-exact and round-tripped through the decoder */
  struct {
    unsigned int cp;
    const char  *utf8; /* NULL = not a valid scalar value, must be rejected */
  } tests[] = {
    { 0x41,     "A"                },
    { 0x7F,     "\x7F"             },
    { 0x80,     "\xC2\x80"         },
    { 0x7FF,    "\xDF\xBF"         },
    { 0x800,    "\xE0\xA0\x80"     },
    { 0xD7FF,   "\xED\x9F\xBF"     },
    { 0xE000,   "\xEE\x80\x80"     },
    { 0xFFFF,   "\xEF\xBF\xBF"     },
    { 0x10000,  "\xF0\x90\x80\x80" },
    { 0x10FFFF, "\xF4\x8F\xBF\xBF" },
    { 0xD800,   NULL               },
    { 0xDFFF,   NULL               },
    { 0x110000, NULL               },
  };
  size_t i;

  for (i = 0; i < sizeof(tests) / sizeof(*tests); i++) {
    ares_buf_t   *buf = ares_buf_create();
    ares_status_t status;
    char         *str = NULL;
    size_t        len = 0;

    ASSERT_NE(nullptr, buf);
    status = ares_buf_append_codepoint(buf, tests[i].cp);

    if (tests[i].utf8 == NULL) {
      EXPECT_EQ(ARES_EBADSTR, status) << "codepoint 0x" << std::hex
                                      << tests[i].cp;
      ares_buf_destroy(buf);
      continue;
    }

    ASSERT_EQ(ARES_SUCCESS, status) << "codepoint 0x" << std::hex
                                    << tests[i].cp;

    str = ares_buf_finish_str(buf, &len);
    buf = NULL;
    ASSERT_NE(nullptr, str);
    EXPECT_EQ(strlen(tests[i].utf8), len);
    EXPECT_STREQ(tests[i].utf8, str);

    /* Round-trip through the decoder */
    {
      ares_buf_t  *rbuf = ares_buf_create_const((const unsigned char *)str,
                                                len);
      unsigned int cp   = 0;

      ASSERT_NE(nullptr, rbuf);
      EXPECT_EQ(ARES_SUCCESS, ares_buf_fetch_codepoint(rbuf, &cp));
      EXPECT_EQ(tests[i].cp, cp);
      EXPECT_EQ((size_t)0, ares_buf_len(rbuf));
      ares_buf_destroy(rbuf);
    }
    ares_free(str);
  }

  /* ares_buf_len_utf8() counts codepoints, not bytes */
  {
    const char *data = "a\xC3\xBC\xE4\xBE\x8B\xF0\x9F\x98\x80"; /* aü例😀 */
    ares_buf_t *buf  = ares_buf_create_const((const unsigned char *)data,
                                             strlen(data));
    size_t      cnt  = 0;

    ASSERT_NE(nullptr, buf);
    EXPECT_EQ(ARES_SUCCESS, ares_buf_len_utf8(buf, &cnt));
    EXPECT_EQ((size_t)4, cnt);
    ares_buf_destroy(buf);
  }

  /* ares_buf_consume_last_charset() semantics */
  {
    ares_buf_t *buf =
      ares_buf_create_const((const unsigned char *)"abc-def", 7);
    size_t      n;

    ASSERT_NE(nullptr, buf);
    /* Found: consumes up to (not including) the last matching character */
    n = ares_buf_consume_last_charset(buf, (const unsigned char *)"-", 1,
                                      ARES_TRUE);
    EXPECT_EQ((size_t)3, n);
    EXPECT_EQ((size_t)4, ares_buf_len(buf)); /* "-def" remains */
    /* Not found, required: SIZE_MAX and nothing is consumed */
    n = ares_buf_consume_last_charset(buf, (const unsigned char *)"@", 1,
                                      ARES_TRUE);
    EXPECT_EQ(SIZE_MAX, n);
    EXPECT_EQ((size_t)4, ares_buf_len(buf));
    /* Not found, not required: consumes the remainder */
    n = ares_buf_consume_last_charset(buf, (const unsigned char *)"@", 1,
                                      ARES_FALSE);
    EXPECT_EQ((size_t)4, n);
    EXPECT_EQ((size_t)0, ares_buf_len(buf));
    /* Empty buffer: SIZE_MAX when required, 0 otherwise */
    n = ares_buf_consume_last_charset(buf, (const unsigned char *)"@", 1,
                                      ARES_TRUE);
    EXPECT_EQ(SIZE_MAX, n);
    n = ares_buf_consume_last_charset(buf, (const unsigned char *)"@", 1,
                                      ARES_FALSE);
    EXPECT_EQ((size_t)0, n);
    ares_buf_destroy(buf);
  }

  /* ares_buf_isprint() */
  {
    ares_buf_t *buf = ares_buf_create_const((const unsigned char *)"abc", 3);
    ASSERT_NE(nullptr, buf);
    EXPECT_EQ(ARES_TRUE, ares_buf_isprint(buf));
    ares_buf_destroy(buf);
    buf = ares_buf_create_const((const unsigned char *)"a\x01" "c", 3);
    ASSERT_NE(nullptr, buf);
    EXPECT_EQ(ARES_FALSE, ares_buf_isprint(buf));
    ares_buf_destroy(buf);
  }
}

// The cache key must distinguish requests whose answers are not
// interchangeable.  Two shapes are easy to get wrong because names reach the
// key unescaped: a request with two questions versus one whose name spells out
// the second, and two requests with the same question count whose names can be
// made to run together.  Both are narrow to reach -- they need a hand-built
// record with more than one question, which real servers reject -- but the key
// asserts they are distinct, so pin it.
TEST_F(LibraryTest, QcacheKeyDistinguishesQuestions) {
  struct qcase {
    const char *n1;
    const char *n2; /* nullptr for a single-question record */
  };
  const qcase cases[] = {
    { "one.example.net",                      "two.example.net"                        },
    { "one.example.net|A|IN|two.example.net", nullptr                                  },
    { "one.example.net",                      "two.example.net|A|IN|three.example.net" },
    { "one.example.net|A|IN|two.example.net", "three.example.net"                      },
  };
  std::vector<std::string> keys;

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    ares_dns_record_t *req = nullptr;
    char              *key = nullptr;

    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                     ARES_RCODE_NOERROR));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_query_add(req, cases[i].n1, ARES_REC_TYPE_A,
                                        ARES_CLASS_IN));
    if (cases[i].n2 != nullptr) {
      EXPECT_EQ(ARES_SUCCESS,
                ares_dns_record_query_add(req, cases[i].n2, ARES_REC_TYPE_A,
                                          ARES_CLASS_IN));
    }

    key = ares_qcache_calc_key(req);
    ASSERT_NE(nullptr, key);
    keys.push_back(std::string(key));
    ares_free_string(key);
    ares_dns_record_destroy(req);
  }

  /* Every one of these is a different request, so every key must differ. */
  for (size_t i = 0; i < keys.size(); i++) {
    for (size_t j = i + 1; j < keys.size(); j++) {
      EXPECT_NE(keys[i], keys[j])
        << "cache key collision between case " << i << " and case " << j
        << ": " << keys[i];
    }
  }
}

static std::string CalcSingleQueryCacheKey(const char *name)
{
  ares_dns_record_t *req = nullptr;
  char              *key = nullptr;
  std::string        out;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_add(req, name, ARES_REC_TYPE_A,
                                                    ARES_CLASS_IN));
  key = ares_qcache_calc_key(req);
  EXPECT_NE(nullptr, key);
  if (key != nullptr) {
    out = key;
  }
  ares_free_string(key);
  ares_dns_record_destroy(req);
  return out;
}

TEST_F(LibraryTest, QcacheKeyEscapedTrailingDot)
{
  /* Ordinary root dot is stripped. */
  EXPECT_EQ(CalcSingleQueryCacheKey("example.com"),
            CalcSingleQueryCacheKey("example.com."));

  /* Escaped trailing dot is part of the label ("a."), not a root dot; the
   * root-qualified spelling "a\.." strips only the final unescaped dot. */
  EXPECT_EQ(CalcSingleQueryCacheKey("a\\."), CalcSingleQueryCacheKey("a\\.."));

  /* Escaped backslash followed by an unescaped root dot strips the root dot. */
  EXPECT_EQ(CalcSingleQueryCacheKey("a\\\\"),
            CalcSingleQueryCacheKey("a\\\\."));

  /* Single-label "." ("\\." / "\\..") must match itself and remain distinct
   * from the root name ("." / ""). */
  EXPECT_EQ(CalcSingleQueryCacheKey("\\."), CalcSingleQueryCacheKey("\\.."));
  EXPECT_EQ(CalcSingleQueryCacheKey(""), CalcSingleQueryCacheKey("."));
  EXPECT_NE(CalcSingleQueryCacheKey("\\."), CalcSingleQueryCacheKey("."));
}

/* Cache a response for name holding data_len bytes of TXT data */
static void QcacheInsertTxt(ares_channel_t *channel, const ares_timeval_t *now,
                            const std::string &name, size_t data_len,
                            unsigned int ttl)
{
  static const unsigned char data[255] = { 0 };
  ares_dns_record_t         *resp      = nullptr;
  ares_dns_rr_t             *rr        = nullptr;
  std::string                key       = name;
  ares_query_t               query;

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&resp, 0, ARES_FLAG_QR, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(resp, name.c_str(), ARES_REC_TYPE_TXT,
                                      ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, resp, ARES_SECTION_ANSWER, name.c_str(),
                                   ARES_REC_TYPE_TXT, ARES_CLASS_IN, ttl));
  while (data_len > 0) {
    size_t len = data_len < sizeof(data) ? data_len : sizeof(data);
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA, data, len));
    data_len -= len;
  }

  memset(&query, 0, sizeof(query));
  query.qcache_key = &key[0];
  EXPECT_EQ(ARES_SUCCESS, ares_qcache_insert(channel, now, &query, resp));
  ares_dns_record_destroy(resp);
}

static bool QcacheHas(ares_channel_t *channel, const ares_timeval_t *now,
                      const std::string &name)
{
  ares_dns_record_t *resp = nullptr;
  ares_status_t status = ares_qcache_fetch(channel, now, name.c_str(), &resp);

  EXPECT_EQ(status == ARES_SUCCESS, resp != nullptr);
  ares_dns_record_destroy(resp);
  return status == ARES_SUCCESS;
}

/* The cache must not grow without limit while entries are still fresh.  When
 * it is full, the least recently used entries make room for new ones. */
TEST_F(LibraryTest, QcacheMemoryLimit)
{
  const size_t        data_len = 60000;
  const size_t        cnt      = 150;
  const size_t        limit    = 8 * 1024 * 1024;
  const size_t        fits     = limit / (data_len + 1024);
  std::vector<bool>   before;
  std::vector<bool>   after;
  size_t              hits    = 0;
  bool                found   = false;
  ares_channel_t     *channel = nullptr;
  ares_timeval_t      now     = { 1000, 0 };
  struct ares_options opts;

  memset(&opts, 0, sizeof(opts));
  opts.qcache_max_ttl = 3600;
  ASSERT_EQ(ARES_SUCCESS,
            ares_init_options(&channel, &opts, ARES_OPT_QUERY_CACHE));

  /* Each new entry expires before the ones already there, and an entry that is
   * looked up all the time expires before any of them.  Neither may be dropped
   * in favor of old entries with a long TTL. */
  QcacheInsertTxt(channel, &now, "used.example.com", data_len, 100);
  for (size_t i = 0; i < cnt; i++) {
    QcacheInsertTxt(channel, &now, std::to_string(i) + ".example.com", data_len,
                    (unsigned int)(3600 - i));
    EXPECT_TRUE(QcacheHas(channel, &now, "used.example.com")) << i;
  }

  for (size_t i = 0; i < cnt; i++) {
    bool hit = QcacheHas(channel, &now, std::to_string(i) + ".example.com");
    /* Everything newer than the first survivor must have survived too */
    EXPECT_TRUE(hit || !found) << i;
    found  = found || hit;
    hits  += hit ? 1 : 0;
  }
  EXPECT_LE((hits + 1) * data_len, limit);
  /* ... and the room there is must be used */
  EXPECT_GE(hits + 1, fits);

  /* Replacing an entry must not use up any room */
  QcacheInsertTxt(channel, &now, "short.example.com", data_len, 1);
  for (size_t i = 0; i < cnt; i++) {
    before.push_back(
      QcacheHas(channel, &now, std::to_string(i) + ".example.com"));
  }
  for (size_t i = 0; i < 3; i++) {
    QcacheInsertTxt(channel, &now, "short.example.com", data_len, 1);
  }
  for (size_t i = 0; i < cnt; i++) {
    after.push_back(
      QcacheHas(channel, &now, std::to_string(i) + ".example.com"));
  }
  EXPECT_EQ(before, after);
  EXPECT_TRUE(QcacheHas(channel, &now, "short.example.com"));

  /* Expired and flushed entries give their room back */
  now.sec += 3600;
  for (size_t i = 0; i < 3; i++) {
    QcacheInsertTxt(channel, &now, std::to_string(i) + ".example.com", data_len,
                    100);
  }
  ares_qcache_flush(channel->qcache);
  for (size_t i = 0; i < fits; i++) {
    QcacheInsertTxt(channel, &now, std::to_string(i) + ".example.com", data_len,
                    100);
  }
  EXPECT_TRUE(QcacheHas(channel, &now, "0.example.com"));

  ares_destroy(channel);
}

#if !defined(_WIN32) && defined(HAVE_UNISTD_H)
/* Read or write all of len bytes on a pipe.  A signal can interrupt the call
 * (EINTR) and a pipe may move fewer bytes than asked for, so loop on both.
 * Returns false on an error, with errno set, or at end of file. */
static bool PipeReadAll(int fd, unsigned char *buf, size_t len)
{
  size_t done = 0;

  while (done < len) {
    ssize_t rv = read(fd, buf + done, len - done);
    if (rv < 0 && errno == EINTR) {
      continue;
    }
    if (rv <= 0) {
      return false;
    }
    done += (size_t)rv;
  }
  return true;
}

static bool PipeWriteAll(int fd, const unsigned char *buf, size_t len)
{
  size_t done = 0;

  while (done < len) {
    ssize_t rv = write(fd, buf + done, len - done);
    if (rv < 0 && errno == EINTR) {
      continue;
    }
    if (rv <= 0) {
      return false;
    }
    done += (size_t)rv;
  }
  return true;
}

/* Fork a child that draws 16 bytes from state, optionally after reinit_cb,
 * while the parent draws 16 from its own copy.  Returns whether the two
 * differ, or -1 if the bytes could not be exchanged. */
static int RandDiffersInChild(ares_rand_state      *state,
                              std::function<bool()> reinit_cb)
{
  unsigned char mine[16];
  unsigned char theirs[16];
  int           fds[2];
  pid_t         pid;
  int           wstatus = 0;
  bool          got;

  if (pipe(fds) != 0) {
    ADD_FAILURE() << "pipe: " << strerror(errno);
    return -1;
  }
  pid = fork();
  if (pid == 0) {
    close(fds[0]);
    if (reinit_cb && !reinit_cb()) {
      _exit(1);
    }
    ares_rand_bytes(state, theirs, sizeof(theirs));
    _exit(PipeWriteAll(fds[1], theirs, sizeof(theirs)) ? 0 : 2);
  }
  /* Close our copy of the write end, so a child that exits early gives end of
   * file rather than leaving the read below blocked */
  close(fds[1]);
  if (pid < 0) {
    ADD_FAILURE() << "fork: " << strerror(errno);
    close(fds[0]);
    return -1;
  }
  ares_rand_bytes(state, mine, sizeof(mine));
  errno = 0;
  got   = PipeReadAll(fds[0], theirs, sizeof(theirs));
  EXPECT_TRUE(got) << "read: " << (errno ? strerror(errno) : "end of file");
  close(fds[0]);
  while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {
  }
  EXPECT_TRUE(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0)
    << "child status " << wstatus;
  if (!got) {
    return -1;
  }
  return memcmp(mine, theirs, sizeof(mine)) != 0 ? 1 : 0;
}

/* A child created by fork() holds a copy of the parent's random byte cache,
 * exactly like a process restored from a snapshot.  Without a reinit, both
 * draw the same bytes; ares_rand_state_reinit() must make them differ. */
static int RandDiffersAfterFork(bool reinit_in_child)
{
  ares_rand_state *state = ares_init_rand_state();
  unsigned char    warm[2];
  int              differs;

  ares_rand_bytes(state, warm, sizeof(warm)); /* fill the cache */
  differs = RandDiffersInChild(state, [state, reinit_in_child]() {
    if (reinit_in_child) {
      ares_rand_state_reinit(state);
    }
    return true;
  });
  ares_destroy_rand_state(state);
  return differs;
}

TEST_F(LibraryTest, RandStateReinitAfterClone) {
  EXPECT_EQ(0, RandDiffersAfterFork(false));
  EXPECT_EQ(1, RandDiffersAfterFork(true));
}

/* The same through the public call: a forked child that calls
 * ares_reinit_after_restore() must draw different bytes from the channel. */
static int ChannelRandDiffersAfterFork(bool reinit_in_child)
{
  ares_channel_t *channel = NULL;
  unsigned char   warm[2];
  int             differs;

  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  ares_rand_bytes(channel->rand_state, warm, sizeof(warm)); /* fill the cache */
  differs =
    RandDiffersInChild(channel->rand_state, [channel, reinit_in_child]() {
      return !reinit_in_child ||
             ares_reinit_after_restore(channel) == ARES_SUCCESS;
    });
  ares_destroy(channel);
  return differs;
}

TEST_F(LibraryTest, ReinitAfterRestoreReseedsAfterClone) {
  EXPECT_EQ(0, ChannelRandDiffersAfterFork(false));
  EXPECT_EQ(1, ChannelRandDiffersAfterFork(true));
}

#  if defined(CARES_TEST_HAVE_SECCOMP_HEADERS) && defined(__NR_getrandom) && \
    defined(PR_SET_SECCOMP) && defined(SECCOMP_MODE_FILTER) &&               \
    defined(SECCOMP_RET_ERRNO)
/* When getrandom() fails with EPERM (e.g. under a container seccomp policy),
 * ares_rand_bytes() must fall back to another backend instead of spinning
 * forever retrying getrandom(). */
TEST_F(LibraryTest, RandFallbackOnGetrandomEperm)
{
  int           fds[2];
  pid_t         pid;
  int           wstatus = 0;
  unsigned char out[32];
  unsigned char zeros[32];
  ssize_t       nread;

  memset(out, 0, sizeof(out));
  memset(zeros, 0, sizeof(zeros));

  ASSERT_EQ(0, pipe(fds));
  pid = fork();
  ASSERT_NE(-1, pid);
  if (pid == 0) {
    struct sock_filter filter[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
               (unsigned int)offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getrandom, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog;
    ares_rand_state  *state;
    unsigned char     buf[32];
    ssize_t           rv;

    close(fds[0]);
    alarm(3);

    prog.len    = (unsigned short)(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
      _exit(77);
    }

    state = ares_init_rand_state();
    if (state == NULL) {
      _exit(2);
    }
    ares_rand_bytes(state, buf, sizeof(buf));
    ares_destroy_rand_state(state);

    rv = write(fds[1], buf, sizeof(buf));
    _exit(rv == (ssize_t)sizeof(buf) ? 0 : 3);
  }

  close(fds[1]);
  nread = read(fds[0], out, sizeof(out));
  close(fds[0]);
  ASSERT_EQ(pid, waitpid(pid, &wstatus, 0));

  if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 77) {
    GTEST_SKIP() << "seccomp filter unavailable in this environment";
  }

  ASSERT_TRUE(WIFEXITED(wstatus))
    << "child did not exit normally (likely spun on getrandom EPERM)";
  EXPECT_EQ(0, WEXITSTATUS(wstatus));
  EXPECT_EQ((ssize_t)sizeof(out), nread);
  EXPECT_NE(0, memcmp(out, zeros, sizeof(out)));
}
#  endif
#endif

TEST_F(LibraryTest, TimevalDiffEqualUsec)
{
  ares_timeval_t start;
  ares_timeval_t stop;
  ares_timeval_t diff;

  start.sec  = 10;
  start.usec = 500000;
  stop.sec   = 11;
  stop.usec  = 500000;
  ares_timeval_diff(&diff, &start, &stop);
  EXPECT_EQ(1, diff.sec);
  EXPECT_EQ(0u, diff.usec);

  stop.sec  = 10;
  stop.usec = 500000;
  ares_timeval_diff(&diff, &start, &stop);
  EXPECT_EQ(0, diff.sec);
  EXPECT_EQ(0u, diff.usec);

  start.sec  = 10;
  start.usec = 750000;
  stop.sec   = 11;
  stop.usec  = 250000;
  ares_timeval_diff(&diff, &start, &stop);
  EXPECT_EQ(0, diff.sec);
  EXPECT_EQ(500000u, diff.usec);
}

#  ifdef CARES_THREADS
TEST_F(LibraryTest, EventThreadInitAllocFail)
{
  static const struct {
    ares_evsys_t evsys;
    const char  *name;
  } backends[] = {
    { ARES_EVSYS_DEFAULT, "default" },
#    ifdef HAVE_POLL
    { ARES_EVSYS_POLL,    "poll"    },
#    endif
#    ifdef HAVE_PIPE
    { ARES_EVSYS_SELECT,  "select"  },
#    endif
  };

  for (const auto &backend : backends) {
    ares_channel_t *channel = nullptr;
    ares_status_t   status  = ARES_ENOMEM;
    int             i;

    SCOPED_TRACE(backend.name);
    ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
    channel->evsys = backend.evsys;

    /* Fail every allocation made while the event thread starts, one at a time,
     * until none is left to fail.  Each failure must be reported and must not
     * leave anything behind in the channel. */
    for (i = 1; i <= 64 && status != ARES_SUCCESS; i++) {
      SCOPED_TRACE(i);

      /* A thread that did start needs the channel lock before its first wait,
       * so it can't use up the failure meant for the initialization. */
      ares_channel_lock(channel);
      SetAllocFail(i);
      status = ares_event_thread_init(channel);
      ClearFails();
      ares_channel_unlock(channel);

      if (status != ARES_SUCCESS) {
        EXPECT_EQ(nullptr, channel->sock_state_cb_data);
        EXPECT_EQ(nullptr, channel->notify_pending_write_cb_data);
        EXPECT_EQ(nullptr, channel->query_enqueue_cb_data);
      } else {
        ares_event_thread_t *e =
          static_cast<ares_event_thread_t *>(channel->sock_state_cb_data);
        size_t registered;

        ares_thread_mutex_lock(e->mutex);
        registered = ares_htable_asvp_num_keys(e->ev_sock_handles) +
                     ares_htable_vpvp_num_keys(e->ev_cust_handles);
        ares_thread_mutex_unlock(e->mutex);

        /* Stop here if the wake handle isn't registered, as destroying the
         * event thread could then wait forever. */
        ASSERT_EQ(1u, registered);
      }
    }
    ASSERT_EQ(ARES_SUCCESS, status);

    ares_event_thread_destroy(channel);
    ares_destroy(channel);
  }
}
#  endif

#  if defined(HAVE_PIPE) && defined(CARES_THREADS) && !defined(_WIN32)
TEST_F(LibraryTest, EventThreadSelectWakePipeRefused)
{
  /* ares_event_select.c defines FD_SETSIZE as 4096 before the system headers.
   * Some systems honor that and some don't, so go above both. */
  const int           limit   = 4096;
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  struct rlimit       rlim;
  std::vector<int>    fds;
  int                 fd;
  int                 status;

  ASSERT_EQ(0, getrlimit(RLIMIT_NOFILE, &rlim));
  if (rlim.rlim_cur < (rlim_t)limit + 16) {
    rlim.rlim_cur = (rlim_t)limit + 16;
    if (setrlimit(RLIMIT_NOFILE, &rlim) != 0) {
      GTEST_SKIP() << "cannot raise RLIMIT_NOFILE above " << limit;
    }
  }

  /* Take every descriptor below the limit so the wake pipe lands above it.
   * select() can't watch it there, so the event thread must refuse to start. */
  do {
    fd = open("/dev/null", O_RDONLY);
    if (fd >= 0) {
      fds.push_back(fd);
    }
  } while (fd >= 0 && fd < limit);

  memset(&opts, 0, sizeof(opts));
  opts.evsys = ARES_EVSYS_SELECT;
  status     = ares_init_options(&channel, &opts, ARES_OPT_EVENT_THREAD);
  for (int used : fds) {
    close(used);
  }

  EXPECT_GE(fd, limit);
  EXPECT_NE(ARES_SUCCESS, status);
  if (status == ARES_SUCCESS) {
    ares_destroy(channel);
  }
}
#  endif

#  if defined(HAVE_POLL) && defined(HAVE_PIPE) && defined(CARES_THREADS) && \
    !defined(_WIN32)
TEST_F(LibraryTest, EventPollWaitAllocFailNoLeak)
{
  int                 fds[2];
  ares_event_thread_t e;
  ares_event_t        ev;
  int                 fail;

  ASSERT_EQ(0, pipe(fds));

  memset(&e, 0, sizeof(e));
  memset(&ev, 0, sizeof(ev));
  e.ev_sock_handles = ares_htable_asvp_create(NULL);
  ASSERT_NE(nullptr, e.ev_sock_handles);

  ev.fd    = fds[0];
  ev.flags = ARES_EVENT_FLAG_READ;
  ASSERT_TRUE(ares_htable_asvp_insert(e.ev_sock_handles, ev.fd, &ev));

  /* Exercise every allocation failure path in ares_evsys_poll.wait (buckets,
   * fdlist, and pollfd).  Failing pollfd must free fdlist instead of leaking.
   */
  for (fail = 1; fail <= 4; fail++) {
    SetAllocFail(fail);
    ares_evsys_poll.wait(&e, 1);
  }
  ClearFails();

  ares_htable_asvp_destroy(e.ev_sock_handles);
  close(fds[0]);
  close(fds[1]);
}
#  endif

#  if defined(HAVE_POLL) && defined(HAVE_PIPE) && defined(CARES_THREADS) && \
    !defined(_WIN32)
static void EventSaveFlags(ares_event_thread_t *e, ares_socket_t fd, void *data,
                           ares_event_flags_t flags)
{
  (void)e;
  (void)fd;
  *static_cast<ares_event_flags_t *>(data) = flags;
}

/* macOS reports a failed or reset connection as POLLHUP without POLLOUT.  Linux
 * adds POLLOUT for a connection, but on both the read end of a pipe whose write
 * end was closed is reported that way. */
TEST_F(LibraryTest, EventPollHangupWithoutPollout)
{
  int                 fds[2];
  struct pollfd       pfd;
  ares_event_thread_t e;
  ares_event_t        ev;
  ares_event_flags_t  flags = ARES_EVENT_FLAG_NONE;

  ASSERT_EQ(0, pipe(fds));
  close(fds[1]);

  memset(&pfd, 0, sizeof(pfd));
  pfd.fd     = fds[0];
  pfd.events = POLLOUT;
  ASSERT_EQ(1, poll(&pfd, 1, 0));
  if (pfd.revents != POLLHUP) {
    close(fds[0]);
    GTEST_SKIP() << "poll() doesn't report a pipe hangup alone here";
  }

  memset(&e, 0, sizeof(e));
  memset(&ev, 0, sizeof(ev));
  e.ev_sock_handles = ares_htable_asvp_create(NULL);
  ASSERT_NE(nullptr, e.ev_sock_handles);

  ev.fd   = fds[0];
  ev.cb   = EventSaveFlags;
  ev.data = &flags;
  ASSERT_TRUE(ares_htable_asvp_insert(e.ev_sock_handles, ev.fd, &ev));

  /* Reported as writable if that is what was waited for, and only then */
  ev.flags = ARES_EVENT_FLAG_WRITE;
  EXPECT_EQ(1u, ares_evsys_poll.wait(&e, 1000));
  EXPECT_EQ(ARES_EVENT_FLAG_READ | ARES_EVENT_FLAG_WRITE, (int)flags);

  ev.flags = ARES_EVENT_FLAG_READ;
  flags    = ARES_EVENT_FLAG_NONE;
  EXPECT_EQ(1u, ares_evsys_poll.wait(&e, 1000));
  EXPECT_EQ(ARES_EVENT_FLAG_READ, (int)flags);

  ares_htable_asvp_destroy(e.ev_sock_handles);
  close(fds[0]);
}
#  endif

#  if defined(HAVE_PIPE) && defined(CARES_THREADS) && !defined(_WIN32)
TEST_F(LibraryTest, EventWaitAllocFailNoBlock)
{
  static const ares_event_sys_t * const backends[] = {
#    ifdef HAVE_POLL
    &ares_evsys_poll,
#    endif
    &ares_evsys_select
  };
  int                 fds[2];
  ares_event_thread_t e;
  ares_event_t        ev;
  int                 fail;

  ASSERT_EQ(0, pipe(fds));

  memset(&e, 0, sizeof(e));
  memset(&ev, 0, sizeof(ev));
  e.ev_sock_handles = ares_htable_asvp_create(NULL);
  ASSERT_NE(nullptr, e.ev_sock_handles);

  ev.fd    = fds[0];
  ev.flags = ARES_EVENT_FLAG_READ;
  ASSERT_TRUE(ares_htable_asvp_insert(e.ev_sock_handles, ev.fd, &ev));

  /* There is data to read, so only a wait that left out the pipe because it
   * couldn't allocate the list of sockets would last until the timeout. */
  ASSERT_EQ(1, write(fds[1], "x", 1));

  for (const ares_event_sys_t *sys : backends) {
    SCOPED_TRACE(sys->name);
    for (fail = 1; fail <= 4; fail++) {
      ares_timeval_t start;
      ares_timeval_t stop;
      ares_timeval_t diff;

      SCOPED_TRACE(fail);
      ares_tvnow(&start);
      SetAllocFail(fail);
      sys->wait(&e, 5000);
      ClearFails();
      ares_tvnow(&stop);
      ares_timeval_diff(&diff, &start, &stop);
      EXPECT_LT(diff.sec, 4);
    }
  }

  ares_htable_asvp_destroy(e.ev_sock_handles);
  close(fds[0]);
  close(fds[1]);
}
#  endif

#  ifndef WIN32
TEST_F(LibraryTest, HostAliasIgnoredWithNoEnv)
{
  ares_channel_t *channel = nullptr;
  char           *alias   = nullptr;
  TempFile        aliases("www www.example.com\n");
  EnvValue        with_env("HOSTALIASES", aliases.filename());

  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  /* HOSTALIASES is honored by default */
  EXPECT_EQ(ARES_SUCCESS, ares_lookup_hostaliases(channel, "www", &alias));
  EXPECT_STREQ("www.example.com", alias);
  ares_free(alias);
  alias = nullptr;

  /* ... but not with ARES_FLAG_NOENV */
  channel->flags |= ARES_FLAG_NOENV;
  EXPECT_EQ(ARES_ENOTFOUND, ares_lookup_hostaliases(channel, "www", &alias));
  EXPECT_EQ(nullptr, alias);

  ares_destroy(channel);
}
#  endif

#  if defined(__linux__) && !defined(__ANDROID__) && defined(HAVE_PIPE) && \
    defined(CARES_THREADS)
TEST_F(LibraryTest, EventConfigChgRefused)
{
  ares_channel_t         *channel   = nullptr;
  ares_event_configchg_t *configchg = nullptr;
  ares_event_thread_t    *e;
  struct ares_options     opts;
  struct rlimit           rlim;
  std::vector<int>        fds;
  bool                    pending = true;
  int                     fd;
  int                     i;

  /* select() can't watch a descriptor at or above FD_SETSIZE, so this needs to
   * be able to open that many. */
  ASSERT_EQ(0, getrlimit(RLIMIT_NOFILE, &rlim));
  if (rlim.rlim_cur < (rlim_t)FD_SETSIZE + 16) {
    rlim.rlim_cur = (rlim_t)FD_SETSIZE + 16;
    if (setrlimit(RLIMIT_NOFILE, &rlim) != 0) {
      GTEST_SKIP() << "cannot raise RLIMIT_NOFILE above " << FD_SETSIZE;
    }
  }

  memset(&opts, 0, sizeof(opts));
  opts.evsys = ARES_EVSYS_SELECT;
  ASSERT_EQ(ARES_SUCCESS,
            ares_init_options(&channel, &opts, ARES_OPT_EVENT_THREAD));
  e = static_cast<ares_event_thread_t *>(channel->sock_state_cb_data);

  /* Take every descriptor select() could watch, then start another monitor.
   * The event thread refuses its descriptor and frees it. */
  do {
    fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      fds.push_back(fd);
    }
  } while (fd >= 0 && fd < (int)FD_SETSIZE);
  EXPECT_GE(fd, (int)FD_SETSIZE);
  EXPECT_EQ(ARES_SUCCESS, ares_event_configchg_init(&configchg, e));
  for (int used : fds) {
    close(used);
  }

  for (i = 0; i < 500 && pending; i++) {
    ares_sleep_time(10);
    ares_thread_mutex_lock(e->mutex);
    pending = ares_llist_len(e->ev_updates) != 0;
    ares_thread_mutex_unlock(e->mutex);
  }
  EXPECT_FALSE(pending);

  /* Must not touch what the event thread already freed */
  ares_event_configchg_destroy(configchg);
  ares_destroy(channel);
}
#  endif

/* Without a monotonic clock a query can look like it started in the future */
TEST_F(LibraryTest, MetricsClockSetBack)
{
  ares_dns_record_t *dnsrec = nullptr;
  ares_server_t      server;
  ares_query_t       query;
  int                i;

  memset(&server, 0, sizeof(server));
  memset(&query, 0, sizeof(query));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  ares_tvnow(&query.ts);
  query.ts.sec += 60;
  ares_metrics_record(&query, &server, ARES_SUCCESS, dnsrec);
  for (i = 0; i < ARES_METRIC_COUNT; i++) {
    EXPECT_EQ((ares_uint64_t)0, server.metrics[i].total_count);
    EXPECT_EQ((ares_uint64_t)0, server.metrics[i].total_ms);
    EXPECT_EQ((unsigned int)0, server.metrics[i].latency_max_ms);
  }

  /* The next good sample is recorded as usual */
  ares_tvnow(&query.ts);
  ares_metrics_record(&query, &server, ARES_SUCCESS, dnsrec);
  for (i = 0; i < ARES_METRIC_COUNT; i++) {
    EXPECT_EQ((ares_uint64_t)1, server.metrics[i].total_count);
    EXPECT_LT(server.metrics[i].latency_max_ms, (unsigned int)60000);
  }

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, BufAppendNumDecAndHexBounds)
{
  ares_buf_t *buf;
  char       *str;
  std::string expected;

  /* Full-width SIZE_MAX previously overflowed ares_pow(10, len). */
  buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_num_dec(buf, SIZE_MAX, 0));
  str = ares_buf_finish_str(buf, NULL);
  ASSERT_NE(nullptr, str);
  EXPECT_EQ(std::to_string(SIZE_MAX), std::string(str));
  ares_free(str);

  /* Zero-padding beyond the bit width of size_t previously caused
   * ares_pow(10, 64) == 0 -> divide-by-zero SIGFPE. */
  buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_num_dec(buf, 42, 64));
  str = ares_buf_finish_str(buf, NULL);
  ASSERT_NE(nullptr, str);
  expected = std::string(62, '0') + "42";
  EXPECT_EQ(expected, std::string(str));
  ares_free(str);

  /* Truncation when len < digit count preserves least-significant digits. */
  buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_num_dec(buf, 12345, 3));
  str = ares_buf_finish_str(buf, NULL);
  ASSERT_NE(nullptr, str);
  EXPECT_STREQ("345", str);
  ares_free(str);

  /* Hex zero-padding beyond sizeof(size_t) * 2 nibbles previously triggered
   * shift-exponent UB. */
  buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS,
            ares_buf_append_num_hex(buf, 0xAB, sizeof(size_t) * 2 + 4));
  str = ares_buf_finish_str(buf, NULL);
  ASSERT_NE(nullptr, str);
  expected = std::string(sizeof(size_t) * 2 + 2, '0') + "AB";
  EXPECT_EQ(expected, std::string(str));
  ares_free(str);
}

TEST_F(LibraryTest, BufAppendHexBytes)
{
  ares_buf_t   *buf;
  ares_buf_t   *ref;
  char         *str;
  char         *refstr;
  unsigned char data[256];
  size_t        i;

  for (i = 0; i < sizeof(data); i++) {
    data[i] = (unsigned char)i;
  }

  /* Every byte value gives the same digits as ares_buf_append_num_hex(b, 2) */
  buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  ref = ares_buf_create();
  ASSERT_NE(nullptr, ref);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_hexbytes(buf, data, sizeof(data)));
  for (i = 0; i < sizeof(data); i++) {
    EXPECT_EQ(ARES_SUCCESS, ares_buf_append_num_hex(ref, data[i], 2));
  }
  str = ares_buf_finish_str(buf, NULL);
  ASSERT_NE(nullptr, str);
  refstr = ares_buf_finish_str(ref, NULL);
  ASSERT_NE(nullptr, refstr);
  EXPECT_EQ(sizeof(data) * 2, ares_strlen(str));
  EXPECT_STREQ(refstr, str);
  EXPECT_EQ(0, std::string(str).compare(0, 6, "000102"));
  EXPECT_EQ(0, std::string(str).compare(sizeof(data) * 2 - 4, 4, "FEFF"));
  ares_free(str);
  ares_free(refstr);

  /* Appends after existing content */
  buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, "x="));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_hexbytes(buf, data + 0xAB, 2));
  str = ares_buf_finish_str(buf, NULL);
  ASSERT_NE(nullptr, str);
  EXPECT_STREQ("x=ABAC", str);
  ares_free(str);

  /* Zero length appends nothing, even with NULL data */
  buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_hexbytes(buf, NULL, 0));
  EXPECT_EQ(0, ares_buf_len(buf));

  /* Misuse */
  EXPECT_EQ(ARES_EFORMERR, ares_buf_append_hexbytes(buf, NULL, 1));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_append_hexbytes(NULL, data, 1));
  EXPECT_EQ(0, ares_buf_len(buf));
  ares_buf_destroy(buf);
}

#endif /* !CARES_SYMBOL_HIDING */

TEST_F(LibraryTest, InetPtoN) {
  struct in_addr a4;
  struct in6_addr a6;
  EXPECT_EQ(1, ares_inet_pton(AF_INET, "1.2.3.4", &a4));
  EXPECT_EQ(1, ares_inet_pton(AF_INET6, "12:34::ff", &a6));
  EXPECT_EQ(1, ares_inet_pton(AF_INET6, "12:34::ffff:1.2.3.4", &a6));
  EXPECT_EQ(0, ares_inet_pton(AF_INET, "xyzzy", &a4));
  // Too many octets is unparsable input, not a system error.
  EXPECT_EQ(0, ares_inet_pton(AF_INET, "1.2.3.4.5", &a4));
  EXPECT_EQ(0, ares_inet_pton(AF_INET, "0x0102030405", &a4));
  EXPECT_EQ(-1, ares_inet_pton(AF_INET+AF_INET6, "1.2.3.4", &a4));
}

// ares_inet_pton() parses addresses, not networks: like inet_pton(3) it must
// reject a "/bits" prefix length.  It used to accept one and, for IPv6, write
// only (bits+7)/8 bytes of dst while still returning 1.
TEST_F(LibraryTest, InetPtoNRejectsPrefixLength) {
  const char *cases6[] = { "::1/0", "ffff::1/16", "2001:db8::1/64",
                           "2001:db8::1/128", "::ffff:1.2.3.4/8",
                           "::ffff:1.2.3.4/32" };
  const char *cases4[] = { "1.2.3.4/8", "1.2.3.4/0", "1.2.3.4/32", "10/8",
                           "0x0a000000/8" };
  unsigned char a4[4];
  unsigned char a6[16];
  size_t        i;

  for (i = 0; i < sizeof(cases6) / sizeof(*cases6); i++) {
    EXPECT_EQ(0, ares_inet_pton(AF_INET6, cases6[i], a6)) << cases6[i];
  }
  for (i = 0; i < sizeof(cases4) / sizeof(*cases4); i++) {
    EXPECT_EQ(0, ares_inet_pton(AF_INET, cases4[i], a4)) << cases4[i];
  }

  // Without a prefix length, the whole destination is written.
  memset(a6, 0x41, sizeof(a6));
  EXPECT_EQ(1, ares_inet_pton(AF_INET6, "ffff::1", a6));
  EXPECT_EQ("ffff:0000:0000:0000:0000:0000:0000:0001",
            AddressToString(a6, 16));
  memset(a6, 0x41, sizeof(a6));
  EXPECT_EQ(1, ares_inet_pton(AF_INET6, "::ffff:1.2.3.4", a6));
  EXPECT_EQ("0000:0000:0000:0000:0000:ffff:0102:0304",
            AddressToString(a6, 16));
  memset(a4, 0x41, sizeof(a4));
  EXPECT_EQ(1, ares_inet_pton(AF_INET, "1.2.3.4", a4));
  EXPECT_EQ("1.2.3.4", AddressToString(a4, 4));
}

// The results below pin the accepted grammar, quirks included (for instance
// "::1.2" is accepted as ::102:0, and "0x0102030405" is a 40 bit network when
// the destination has room for it).
struct InetPtonCase {
  int         af;
  const char *src;
  int         ret;
  const char *hex;  // dst as hex on success
};

static std::string InetPtonHex(const unsigned char *data, size_t len)
{
  static const char digits[] = "0123456789abcdef";
  std::string       out;
  for (size_t i = 0; i < len; i++) {
    out += digits[data[i] >> 4];
    out += digits[data[i] & 0xf];
  }
  return out;
}

TEST_F(LibraryTest, InetPtoNTable)
{
  static const InetPtonCase cases[] = {
    { AF_INET,  "",                                                   0, ""                                 },
    { AF_INET,  "0",                                                  1, "00000000"                         },
    { AF_INET,  "1",                                                  1, "01000000"                         },
    { AF_INET,  "10",                                                 1, "0a000000"                         },
    { AF_INET,  "10.1",                                               1, "0a010000"                         },
    { AF_INET,  "10.1.2",                                             1, "0a010200"                         },
    { AF_INET,  "1.2.3.4",                                            1, "01020304"                         },
    { AF_INET,  "1.2.3.4.5",                                          0, ""                                 },
    { AF_INET,  "255.255.255.255",                                    1, "ffffffff"                         },
    { AF_INET,  "256.1.1.1",                                          0, ""                                 },
    { AF_INET,  "1.2.3.256",                                          0, ""                                 },
    { AF_INET,  "001.002.003.004",                                    1, "01020304"                         },
    { AF_INET,  "0000000001.2.3.4",                                   1, "01020304"                         },
    { AF_INET,  "127.0.0.1",                                          1, "7f000001"                         },
    { AF_INET,  "128.1",                                              1, "80010000"                         },
    { AF_INET,  "191.255",                                            1, "bfff0000"                         },
    { AF_INET,  "192.168.1",                                          1, "c0a80100"                         },
    { AF_INET,  "192.168.1.0/24",                                     0, ""                                 },
    { AF_INET,  "223.1.2",                                            1, "df010200"                         },
    { AF_INET,  "224",                                                1, "e0000000"                         },
    { AF_INET,  "224.0",                                              1, "e0000000"                         },
    { AF_INET,  "224.0.0.1",                                          1, "e0000001"                         },
    { AF_INET,  "239.1",                                              1, "ef010000"                         },
    { AF_INET,  "240",                                                1, "f0000000"                         },
    { AF_INET,  "240.1.2.3",                                          1, "f0010203"                         },
    { AF_INET,  "255",                                                1, "ff000000"                         },
    { AF_INET,  "10/8",                                               0, ""                                 },
    { AF_INET,  "10/0",                                               0, ""                                 },
    { AF_INET,  "10/32",                                              0, ""                                 },
    { AF_INET,  "10/33",                                              0, ""                                 },
    { AF_INET,  "10/08",                                              0, ""                                 },
    { AF_INET,  "10/",                                                0, ""                                 },
    { AF_INET,  "10/8/8",                                             0, ""                                 },
    { AF_INET,  "10/8x",                                              0, ""                                 },
    { AF_INET,  "10.0.0.0/8",                                         0, ""                                 },
    { AF_INET,  "1.2.3.4/32",                                         0, ""                                 },
    { AF_INET,  "1.2.3.4/31",                                         0, ""                                 },
    { AF_INET,  "1.2.3.4/0",                                          0, ""                                 },
    { AF_INET,  "192.5.5.240/28",                                     0, ""                                 },
    { AF_INET,  "1.",                                                 0, ""                                 },
    { AF_INET,  "1..2",                                               0, ""                                 },
    { AF_INET,  ".1",                                                 0, ""                                 },
    { AF_INET,  "1.2.3.4.",                                           0, ""                                 },
    { AF_INET,  "1.2.3.4 ",                                           0, ""                                 },
    { AF_INET,  " 1.2.3.4",                                           0, ""                                 },
    { AF_INET,  "1.2.3.a",                                            0, ""                                 },
    { AF_INET,  "0x",                                                 0, ""                                 },
    { AF_INET,  "0x1",                                                1, "10000000"                         },
    { AF_INET,  "0x12",                                               1, "12000000"                         },
    { AF_INET,  "0x123",                                              1, "12300000"                         },
    { AF_INET,  "0x01020304",                                         1, "01020304"                         },
    { AF_INET,  "0X01020304",                                         1, "01020304"                         },
    { AF_INET,  "0x0102030405",                                       0, ""                                 },
    { AF_INET,  "0xAbCdEf01",                                         1, "abcdef01"                         },
    { AF_INET,  "0xfg",                                               0, ""                                 },
    { AF_INET,  "0x12/8",                                             0, ""                                 },
    { AF_INET,  "0x12/",                                              0, ""                                 },
    { AF_INET,  "0x1/0",                                              0, ""                                 },
    { AF_INET,  "0xF0",                                               1, "f0000000"                         },
    { AF_INET,  "0xE0",                                               1, "e0000000"                         },
    { AF_INET,  "0x0a000000/8",                                       0, ""                                 },
    { AF_INET,  "0x.1",                                               0, ""                                 },
    { AF_INET,  "00x1",                                               0, ""                                 },
    { AF_INET,  "xyzzy",                                              0, ""                                 },
    { AF_INET6, "::",                                                 1, "00000000000000000000000000000000" },
    { AF_INET6, "::1",                                                1, "00000000000000000000000000000001" },
    { AF_INET6, "1::",                                                1, "00010000000000000000000000000000" },
    { AF_INET6, ":",                                                  0, ""                                 },
    { AF_INET6, ":::",                                                0, ""                                 },
    { AF_INET6, ":1",                                                 0, ""                                 },
    { AF_INET6, "1:",                                                 0, ""                                 },
    { AF_INET6, "::1:",                                               0, ""                                 },
    { AF_INET6, "1::2::3",                                            0, ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7:8",                                    1, "00010002000300040005000600070008" },
    { AF_INET6, "1:2:3:4:5:6:7",                                      0, ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7:8:9",                                  0, ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7::",                                    1, "00010002000300040005000600070000" },
    { AF_INET6, "::2:3:4:5:6:7:8",                                    1, "00000002000300040005000600070008" },
    { AF_INET6, "1:2:3:4:5:6:7::8",                                   0, ""                                 },
    { AF_INET6, "1::2:3:4:5:6:7:8",                                   0, ""                                 },
    { AF_INET6, "12:34::ff",                                          1, "001200340000000000000000000000ff" },
    { AF_INET6, "FFFF:ffff::AbCd",                                    1, "ffffffff00000000000000000000abcd" },
    { AF_INET6, "12345::",                                            0, ""                                 },
    { AF_INET6, "::12345",                                            0, ""                                 },
    { AF_INET6, "::g",                                                0, ""                                 },
    { AF_INET6, "2001:db8::1",                                        1, "20010db8000000000000000000000001" },
    { AF_INET6, "2001:db8::1/64",                                     0, ""                                 },
    { AF_INET6, "2001:db8::1/128",                                    0, ""                                 },
    { AF_INET6, "2001:db8::1/129",                                    0, ""                                 },
    { AF_INET6, "2001:db8::1/0",                                      0, ""                                 },
    { AF_INET6, "2001:db8::1/00",                                     0, ""                                 },
    { AF_INET6, "2001:db8::1/064",                                    0, ""                                 },
    { AF_INET6, "2001:db8::1/",                                       0, ""                                 },
    { AF_INET6, "2001:db8::1/6 4",                                    0, ""                                 },
    { AF_INET6, "2001:db8::/32",                                      0, ""                                 },
    { AF_INET6, "ffff::1/16",                                         0, ""                                 },
    { AF_INET6, "::/0",                                               0, ""                                 },
    { AF_INET,  "/64",                                                0, ""                                 },
    { AF_INET6, "::1/64/64",                                          0, ""                                 },
    { AF_INET6, "::ffff:1.2.3.4",                                     1, "00000000000000000000ffff01020304" },
    { AF_INET6, "::ffff:1.2.3.4/96",                                  0, ""                                 },
    { AF_INET6, "::1.2.3.4",                                          1, "00000000000000000000000001020304" },
    { AF_INET6, "::1.2",                                              1, "00000000000000000000000001020000" },
    { AF_INET6, "::1.2.3",                                            1, "00000000000000000000000001020300" },
    { AF_INET6, "::1.2.3.4.5",                                        0, ""                                 },
    { AF_INET6, "::1.2.3.256",                                        0, ""                                 },
    { AF_INET6, "1.2.3.4::",                                          0, ""                                 },
    { AF_INET6, "1:2:3:4:5:6:1.2.3.4",                                1, "00010002000300040005000601020304" },
    { AF_INET6, "1:2:3:4:5:6:7:1.2.3.4",                              0, ""                                 },
    { AF_INET6, "1:2:3:4:5:1.2.3.4",                                  0, ""                                 },
    { AF_INET6, "::0a.1.2.3",                                         0, ""                                 },
    { AF_INET6, "::00001.2.3.4",                                      0, ""                                 },
    { AF_INET6, "::1234.1.1.1",                                       0, ""                                 },
    { AF_INET6, "::ffff:01.02.03.04",                                 1, "00000000000000000000ffff01020304" },
    { AF_INET6, "::ffff:1.2.3.4x",                                    0, ""                                 },
    { AF_INET6, "::1.2.3.4:5",                                        0, ""                                 },
    { AF_INET6, "12:34::ffff:1.2.3.4",                                1, "00120034000000000000ffff01020304" },
    { AF_INET6, "fe80::1%eth0",                                       0, ""                                 },
    { AF_INET6, "[::1]",                                              0, ""                                 },
    { AF_INET6, "0:0:0:0:0:0:0:0",                                    1, "00000000000000000000000000000000" },
    { AF_INET6, "0000:0000:0000:0000:0000:0000:0000:0000",            1,
     "00000000000000000000000000000000"                                                                     },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",        0, ""                                 },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",      1,
     "ffffffffffffffffffffffffffffffff"                                                                     },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128",  0, ""                                 },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/1280", 0, ""                                 },
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const InetPtonCase &c   = cases[i];
    size_t              len = (c.af == AF_INET) ? 4 : 16;
    unsigned char       dst[17];

    memset(dst, 0xA5, sizeof(dst));
    EXPECT_EQ(c.ret, ares_inet_pton(c.af, c.src, dst)) << c.src;
    if (c.ret == 1) {
      EXPECT_EQ(std::string(c.hex), InetPtonHex(dst, len)) << c.src;
    }
    // Never writes past the address
    EXPECT_EQ(0xA5, dst[len]) << c.src;
  }
}

// SOCKERRNO after a failed parse, for the values ares_socket.h doesn't map
#ifdef USE_WINSOCK
static const int kPtonNoMem   = (int)WSA_NOT_ENOUGH_MEMORY;
static const int kPtonInvalid = (int)WSA_INVALID_PARAMETER;
#else
static const int kPtonNoMem   = ENOMEM;
static const int kPtonInvalid = ENOENT;
#endif

TEST_F(LibraryTest, InetPtoNAllocFail)
{
  static const struct {
    int         af;
    const char *src;
  } cases[] = {
    { AF_INET,  "1.2.3.4"   },
    { AF_INET6, "::1"       },
    { AF_INET6, "::1.2.3.4" },
    { AF_INET6, "bogus"     },
  };

  for (const auto &c : cases) {
    unsigned char dst[16];
    int           ret = ares_inet_pton(c.af, c.src, dst);

    // Out of memory is not "not an address"
    SetAllocFail(1);
    SET_SOCKERRNO(0);
    EXPECT_EQ(-1, ares_inet_pton(c.af, c.src, dst)) << c.src;
    EXPECT_EQ(kPtonNoMem, SOCKERRNO) << c.src;
    // There is no second allocation
    SetAllocFail(2);
    EXPECT_EQ(ret, ares_inet_pton(c.af, c.src, dst)) << c.src;
    ClearFails();
  }
}

TEST_F(LibraryTest, DnsPtonAllocFail)
{
  struct ares_addr addr;
  size_t           len = 99;

  memset(&addr, 0, sizeof(addr));
  addr.family = AF_UNSPEC;
  SetAllocFail(1);
  SET_SOCKERRNO(0);
  EXPECT_EQ(nullptr, ares_dns_pton("::1", &addr, &len));
  EXPECT_EQ(kPtonNoMem, SOCKERRNO);
  EXPECT_EQ((size_t)0, len);
  // It isn't tried as IPv4 first, so there is no second allocation
  SetAllocFail(2);
  EXPECT_NE(nullptr, ares_dns_pton("::1", &addr, &len));
  EXPECT_EQ((size_t)16, len);
  ClearFails();

  // No other error leaves an earlier out of memory in place
  auto error = [](const char *ipaddr, struct ares_addr *a, size_t *out_len) {
    SET_SOCKERRNO(kPtonNoMem);
    EXPECT_EQ(nullptr, ares_dns_pton(ipaddr, a, out_len));
    return SOCKERRNO;
  };
  EXPECT_EQ(EINVAL, error("::1", &addr, nullptr));
  EXPECT_EQ(EINVAL, error("::1", nullptr, &len));
  EXPECT_EQ(EINVAL, error(nullptr, &addr, &len));
  addr.family = AF_INET;
  EXPECT_EQ(kPtonInvalid, error("::1", &addr, &len));
  addr.family = -1;
  EXPECT_EQ(EAFNOSUPPORT, error("::1", &addr, &len));
}

#ifndef CARES_SYMBOL_HIDING
struct InetNetPtonCase {
  int         af;
  const char *src;
  size_t      size;
  int         ret;  // bits
  const char *hex;  // all size bytes of dst as hex on success
};

TEST_F(LibraryTest, InetNetPtoNTable)
{
  static const InetNetPtonCase cases[] = {
    { AF_INET,  "",                                                   4,  -1,  ""                                 },
    { AF_INET,  "0",                                                  4,  8,   "00000000"                         },
    { AF_INET,  "1",                                                  4,  8,   "01000000"                         },
    { AF_INET,  "10",                                                 4,  8,   "0a000000"                         },
    { AF_INET,  "10.1",                                               4,  16,  "0a010000"                         },
    { AF_INET,  "10.1.2",                                             4,  24,  "0a010200"                         },
    { AF_INET,  "10.1.2",                                             2,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4",                                            4,  32,  "01020304"                         },
    { AF_INET,  "1.2.3.4",                                            2,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4.5",                                          4,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4.5",                                          5,  40,  "0102030405"                       },
    { AF_INET,  "255.255.255.255",                                    4,  32,  "ffffffff"                         },
    { AF_INET,  "255.255.255.255",                                    2,  -1,  ""                                 },
    { AF_INET,  "256.1.1.1",                                          4,  -1,  ""                                 },
    { AF_INET,  "1.2.3.256",                                          4,  -1,  ""                                 },
    { AF_INET,  "001.002.003.004",                                    4,  32,  "01020304"                         },
    { AF_INET,  "001.002.003.004",                                    2,  -1,  ""                                 },
    { AF_INET,  "0000000001.2.3.4",                                   4,  32,  "01020304"                         },
    { AF_INET,  "0000000001.2.3.4",                                   2,  -1,  ""                                 },
    { AF_INET,  "127.0.0.1",                                          4,  32,  "7f000001"                         },
    { AF_INET,  "127.0.0.1",                                          2,  -1,  ""                                 },
    { AF_INET,  "128.1",                                              4,  16,  "80010000"                         },
    { AF_INET,  "191.255",                                            4,  16,  "bfff0000"                         },
    { AF_INET,  "192.168.1",                                          4,  24,  "c0a80100"                         },
    { AF_INET,  "192.168.1",                                          2,  -1,  ""                                 },
    { AF_INET,  "192.168.1.0/24",                                     4,  24,  "c0a80100"                         },
    { AF_INET,  "192.168.1.0/24",                                     2,  -1,  ""                                 },
    { AF_INET,  "223.1.2",                                            4,  24,  "df010200"                         },
    { AF_INET,  "223.1.2",                                            2,  -1,  ""                                 },
    { AF_INET,  "224",                                                4,  4,   "e0000000"                         },
    { AF_INET,  "224.0",                                              4,  16,  "e0000000"                         },
    { AF_INET,  "224.0.0.1",                                          4,  32,  "e0000001"                         },
    { AF_INET,  "224.0.0.1",                                          2,  -1,  ""                                 },
    { AF_INET,  "239.1",                                              4,  16,  "ef010000"                         },
    { AF_INET,  "240",                                                4,  32,  "f0000000"                         },
    { AF_INET,  "240",                                                2,  -1,  ""                                 },
    { AF_INET,  "240.1.2.3",                                          4,  32,  "f0010203"                         },
    { AF_INET,  "240.1.2.3",                                          2,  -1,  ""                                 },
    { AF_INET,  "255",                                                4,  32,  "ff000000"                         },
    { AF_INET,  "255",                                                2,  -1,  ""                                 },
    { AF_INET,  "10/8",                                               4,  8,   "0a000000"                         },
    { AF_INET,  "10/0",                                               4,  0,   "0a000000"                         },
    { AF_INET,  "10/32",                                              4,  32,  "0a000000"                         },
    { AF_INET,  "10/32",                                              2,  -1,  ""                                 },
    { AF_INET,  "10/33",                                              4,  -1,  ""                                 },
    { AF_INET,  "10/08",                                              4,  8,   "0a000000"                         },
    { AF_INET,  "10/",                                                4,  -1,  ""                                 },
    { AF_INET,  "10/8/8",                                             4,  -1,  ""                                 },
    { AF_INET,  "10/8x",                                              4,  -1,  ""                                 },
    { AF_INET,  "10.0.0.0/8",                                         4,  8,   "0a000000"                         },
    { AF_INET,  "10.0.0.0/8",                                         2,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4/32",                                         4,  32,  "01020304"                         },
    { AF_INET,  "1.2.3.4/32",                                         2,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4/31",                                         4,  31,  "01020304"                         },
    { AF_INET,  "1.2.3.4/31",                                         2,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4/0",                                          4,  0,   "01020304"                         },
    { AF_INET,  "1.2.3.4/0",                                          2,  -1,  ""                                 },
    { AF_INET,  "192.5.5.240/28",                                     4,  28,  "c00505f0"                         },
    { AF_INET,  "192.5.5.240/28",                                     2,  -1,  ""                                 },
    { AF_INET,  "1.",                                                 4,  -1,  ""                                 },
    { AF_INET,  "1..2",                                               4,  -1,  ""                                 },
    { AF_INET,  ".1",                                                 4,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4.",                                           4,  -1,  ""                                 },
    { AF_INET,  "1.2.3.4 ",                                           4,  -1,  ""                                 },
    { AF_INET,  " 1.2.3.4",                                           4,  -1,  ""                                 },
    { AF_INET,  "1.2.3.a",                                            4,  -1,  ""                                 },
    { AF_INET,  "0x",                                                 4,  -1,  ""                                 },
    { AF_INET,  "0x1",                                                4,  8,   "10000000"                         },
    { AF_INET,  "0x12",                                               4,  8,   "12000000"                         },
    { AF_INET,  "0x123",                                              4,  16,  "12300000"                         },
    { AF_INET,  "0x01020304",                                         4,  32,  "01020304"                         },
    { AF_INET,  "0x01020304",                                         2,  -1,  ""                                 },
    { AF_INET,  "0X01020304",                                         4,  32,  "01020304"                         },
    { AF_INET,  "0X01020304",                                         2,  -1,  ""                                 },
    { AF_INET,  "0x0102030405",                                       4,  -1,  ""                                 },
    { AF_INET,  "0x0102030405",                                       5,  40,  "0102030405"                       },
    { AF_INET,  "0xAbCdEf01",                                         4,  32,  "abcdef01"                         },
    { AF_INET,  "0xAbCdEf01",                                         2,  -1,  ""                                 },
    { AF_INET,  "0xfg",                                               4,  -1,  ""                                 },
    { AF_INET,  "0x12/8",                                             4,  8,   "12000000"                         },
    { AF_INET,  "0x12/",                                              4,  -1,  ""                                 },
    { AF_INET,  "0x1/0",                                              4,  0,   "10000000"                         },
    { AF_INET,  "0xF0",                                               4,  32,  "f0000000"                         },
    { AF_INET,  "0xF0",                                               2,  -1,  ""                                 },
    { AF_INET,  "0xE0",                                               4,  4,   "e0000000"                         },
    { AF_INET,  "0x0a000000/8",                                       4,  8,   "0a000000"                         },
    { AF_INET,  "0x0a000000/8",                                       2,  -1,  ""                                 },
    { AF_INET,  "0x.1",                                               4,  -1,  ""                                 },
    { AF_INET,  "00x1",                                               4,  -1,  ""                                 },
    { AF_INET,  "xyzzy",                                              4,  -1,  ""                                 },
    { AF_INET6, "::",                                                 16, 128, "00000000000000000000000000000000" },
    { AF_INET6, "::",                                                 8,  -1,  ""                                 },
    { AF_INET6, "::1",                                                16, 128, "00000000000000000000000000000001" },
    { AF_INET6, "::1",                                                8,  -1,  ""                                 },
    { AF_INET6, "1::",                                                16, 128, "00010000000000000000000000000000" },
    { AF_INET6, "1::",                                                8,  -1,  ""                                 },
    { AF_INET6, ":",                                                  16, -1,  ""                                 },
    { AF_INET6, ":::",                                                16, -1,  ""                                 },
    { AF_INET6, ":1",                                                 16, -1,  ""                                 },
    { AF_INET6, "1:",                                                 16, -1,  ""                                 },
    { AF_INET6, "::1:",                                               16, -1,  ""                                 },
    { AF_INET6, "1::2::3",                                            16, -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7:8",                                    16, 128,
     "00010002000300040005000600070008"                                                                           },
    { AF_INET6, "1:2:3:4:5:6:7:8",                                    8,  -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7",                                      16, -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7:8:9",                                  16, -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7::",                                    16, 128,
     "00010002000300040005000600070000"                                                                           },
    { AF_INET6, "1:2:3:4:5:6:7::",                                    8,  -1,  ""                                 },
    { AF_INET6, "::2:3:4:5:6:7:8",                                    16, 128,
     "00000002000300040005000600070008"                                                                           },
    { AF_INET6, "::2:3:4:5:6:7:8",                                    8,  -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7::8",                                   16, -1,  ""                                 },
    { AF_INET6, "1::2:3:4:5:6:7:8",                                   16, -1,  ""                                 },
    { AF_INET6, "12:34::ff",                                          16, 128, "001200340000000000000000000000ff" },
    { AF_INET6, "12:34::ff",                                          8,  -1,  ""                                 },
    { AF_INET6, "FFFF:ffff::AbCd",                                    16, 128,
     "ffffffff00000000000000000000abcd"                                                                           },
    { AF_INET6, "FFFF:ffff::AbCd",                                    8,  -1,  ""                                 },
    { AF_INET6, "12345::",                                            16, -1,  ""                                 },
    { AF_INET6, "::12345",                                            16, -1,  ""                                 },
    { AF_INET6, "::g",                                                16, -1,  ""                                 },
    { AF_INET6, "2001:db8::1",                                        16, 128, "20010db8000000000000000000000001" },
    { AF_INET6, "2001:db8::1",                                        8,  -1,  ""                                 },
    { AF_INET6, "2001:db8::1/64",                                     16, 64,  "20010db8000000000000000000000000" },
    { AF_INET6, "2001:db8::1/128",                                    16, 128,
     "20010db8000000000000000000000001"                                                                           },
    { AF_INET6, "2001:db8::1/128",                                    8,  -1,  ""                                 },
    { AF_INET6, "2001:db8::1/129",                                    16, -1,  ""                                 },
    { AF_INET6, "2001:db8::1/0",                                      16, 0,   "00000000000000000000000000000000" },
    { AF_INET6, "2001:db8::1/00",                                     16, -1,  ""                                 },
    { AF_INET6, "2001:db8::1/064",                                    16, -1,  ""                                 },
    { AF_INET6, "2001:db8::1/",                                       16, -1,  ""                                 },
    { AF_INET6, "2001:db8::1/6 4",                                    16, -1,  ""                                 },
    { AF_INET6, "2001:db8::/32",                                      16, 32,  "20010db8000000000000000000000000" },
    { AF_INET6, "ffff::1/16",                                         16, 16,  "ffff0000000000000000000000000000" },
    { AF_INET6, "::/0",                                               16, 0,   "00000000000000000000000000000000" },
    { AF_INET,  "/64",                                                4,  -1,  ""                                 },
    { AF_INET6, "::1/64/64",                                          16, -1,  ""                                 },
    { AF_INET6, "::ffff:1.2.3.4",                                     16, 128, "00000000000000000000ffff01020304" },
    { AF_INET6, "::ffff:1.2.3.4",                                     8,  -1,  ""                                 },
    { AF_INET6, "::ffff:1.2.3.4/96",                                  16, 96,
     "00000000000000000000ffff00000000"                                                                           },
    { AF_INET6, "::ffff:1.2.3.4/96",                                  8,  -1,  ""                                 },
    { AF_INET6, "::1.2.3.4",                                          16, 128, "00000000000000000000000001020304" },
    { AF_INET6, "::1.2.3.4",                                          8,  -1,  ""                                 },
    { AF_INET6, "::1.2",                                              16, 128, "00000000000000000000000001020000" },
    { AF_INET6, "::1.2",                                              8,  -1,  ""                                 },
    { AF_INET6, "::1.2.3",                                            16, 128, "00000000000000000000000001020300" },
    { AF_INET6, "::1.2.3",                                            8,  -1,  ""                                 },
    { AF_INET6, "::1.2.3.4.5",                                        16, -1,  ""                                 },
    { AF_INET6, "::1.2.3.256",                                        16, -1,  ""                                 },
    { AF_INET6, "1.2.3.4::",                                          16, -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:6:1.2.3.4",                                16, 128,
     "00010002000300040005000601020304"                                                                           },
    { AF_INET6, "1:2:3:4:5:6:1.2.3.4",                                8,  -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:6:7:1.2.3.4",                              16, -1,  ""                                 },
    { AF_INET6, "1:2:3:4:5:1.2.3.4",                                  16, -1,  ""                                 },
    { AF_INET6, "::0a.1.2.3",                                         16, -1,  ""                                 },
    { AF_INET6, "::00001.2.3.4",                                      16, -1,  ""                                 },
    { AF_INET6, "::1234.1.1.1",                                       16, -1,  ""                                 },
    { AF_INET6, "::ffff:01.02.03.04",                                 16, 128,
     "00000000000000000000ffff01020304"                                                                           },
    { AF_INET6, "::ffff:01.02.03.04",                                 8,  -1,  ""                                 },
    { AF_INET6, "::ffff:1.2.3.4x",                                    16, -1,  ""                                 },
    { AF_INET6, "::1.2.3.4:5",                                        16, -1,  ""                                 },
    { AF_INET6, "12:34::ffff:1.2.3.4",                                16, 128,
     "00120034000000000000ffff01020304"                                                                           },
    { AF_INET6, "12:34::ffff:1.2.3.4",                                8,  -1,  ""                                 },
    { AF_INET6, "fe80::1%eth0",                                       16, -1,  ""                                 },
    { AF_INET6, "[::1]",                                              16, -1,  ""                                 },
    { AF_INET6, "0:0:0:0:0:0:0:0",                                    16, 128,
     "00000000000000000000000000000000"                                                                           },
    { AF_INET6, "0:0:0:0:0:0:0:0",                                    8,  -1,  ""                                 },
    { AF_INET6, "0000:0000:0000:0000:0000:0000:0000:0000",            16, 128,
     "00000000000000000000000000000000"                                                                           },
    { AF_INET6, "0000:0000:0000:0000:0000:0000:0000:0000",            8,  -1,  ""                                 },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",        16, 128,
     "ffffffffffffffffffffffffffffffff"                                                                           },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",        8,  -1,  ""                                 },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",      16, 128,
     "ffffffffffffffffffffffffffffffff"                                                                           },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",      8,  -1,  ""                                 },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128",  16, 128,
     "ffffffffffffffffffffffffffffffff"                                                                           },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128",  8,  -1,
     ""                                                                                                           },
    { AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/1280", 16, -1,
     ""                                                                                                           },
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    const InetNetPtonCase &c = cases[i];
    unsigned char          dst[17];

    memset(dst, 0xA5, sizeof(dst));
    EXPECT_EQ(c.ret, ares_inet_net_pton(c.af, c.src, dst, c.size))
      << c.src << " size " << c.size;
    if (c.ret >= 0) {
      EXPECT_EQ(std::string(c.hex), InetPtonHex(dst, c.size))
        << c.src << " size " << c.size;
    }
    // Never writes past size
    EXPECT_EQ(0xA5, dst[c.size]) << c.src << " size " << c.size;
  }
}

TEST_F(LibraryTest, InetNetPtoNErrno)
{
  unsigned char dst[16];

  // A prefix length with no address in front of it
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "/64", dst, sizeof(dst)));

  SET_SOCKERRNO(0);
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "1.2.3.4.5", dst, 4));
  EXPECT_EQ(EMSGSIZE, SOCKERRNO);
  SET_SOCKERRNO(0);
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET, "1.2.3.x", dst, 4));
  EXPECT_EQ(kPtonInvalid, SOCKERRNO);
  SET_SOCKERRNO(0);
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "2001:db8::1/64", dst, 7));
  EXPECT_EQ(EMSGSIZE, SOCKERRNO);
  SET_SOCKERRNO(0);
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, "2001:db8::1/129", dst, 16));
  EXPECT_EQ(kPtonInvalid, SOCKERRNO);

  // A valid address, but too long for a network
  std::string toolong = "::1.2.3." + std::string(64, '0') + "4";
  EXPECT_EQ(1, ares_inet_pton(AF_INET6, toolong.c_str(), dst));
  SET_SOCKERRNO(0);
  EXPECT_EQ(-1, ares_inet_net_pton(AF_INET6, toolong.c_str(), dst, 16));
  EXPECT_EQ(EMSGSIZE, SOCKERRNO);

  for (const char *src : { "10/8", "2001:db8::/32", "::ffff:1.2.3.4/32" }) {
    int af   = (ares_strchr(src, ':') != nullptr) ? AF_INET6 : AF_INET;
    int bits = ares_inet_net_pton(af, src, dst, sizeof(dst));

    SetAllocFail(1);
    SET_SOCKERRNO(0);
    EXPECT_EQ(-1, ares_inet_net_pton(af, src, dst, sizeof(dst))) << src;
    EXPECT_EQ(kPtonNoMem, SOCKERRNO) << src;
    // There is no second allocation
    SetAllocFail(2);
    EXPECT_EQ(bits, ares_inet_net_pton(af, src, dst, sizeof(dst))) << src;
    ClearFails();
  }
}

// Fails each allocation op makes in turn, the ones in the address parsers
// included.  Every one must end in ARES_ENOMEM: a caller may neither ignore it
// nor take it for "not an address".
static void PtonCallerAllocFail(const char                           *what,
                                const std::function<ares_status_t()> &op)
{
  ares_status_t status = ARES_ENOMEM;

  // SetAllocFail() can fail one of the next 64 allocations
  for (int nth = 1; nth <= 64 && status == ARES_ENOMEM; nth++) {
    LibraryTest::SetAllocFail(nth);
    status = op();
    // Success needs the failure to be still pending, else op ignored it
    EXPECT_EQ(LibraryTest::AllocFailPending() ? ARES_SUCCESS : ARES_ENOMEM,
              status)
      << what << " " << nth;
    LibraryTest::ClearFails();
  }
  EXPECT_EQ(ARES_SUCCESS, status) << what;
}

TEST_F(LibraryTest, PtonCallerAllocFailLookup)
{
  TempFile                   onefile("2001:db8::1 example.com\n");
  TempFile                   twofile("1.2.3.4 example.com\n"
                                     "2001:db8::1 example.com\n");
  ares_channel_t            *channel = nullptr;
  const ares_hosts_entry_t  *entry   = nullptr;
  struct ares_options        opts;
  struct ares_addrinfo_hints hints;

  memset(&opts, 0, sizeof(opts));
  opts.hosts_path = const_cast<char *>(onefile.filename());
  ASSERT_EQ(ARES_SUCCESS,
            ares_init_options(&channel, &opts, ARES_OPT_HOSTS_FILE));
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;

  for (int flags : { 0, ARES_AI_NUMERICHOST }) {
    hints.ai_flags = flags | ARES_AI_NOSORT | ARES_AI_NUMERICSERV;
    for (const char *name : { "1.2.3.4", "2001:db8::1", "fe80::1" }) {
      PtonCallerAllocFail(name, [&]() {
        AddrInfoResult result;
        ares_getaddrinfo(channel, name, "80", &hints, AddrInfoCallback,
                         &result);
        ares_cancel(channel);  // Should it have gone on to a DNS query
        return (ares_status_t)result.status_;
      });
    }
  }

  PtonCallerAllocFail("hosts file", [&]() {
    // Read the hosts file each time
    ares_hosts_file_destroy(channel->hf);
    channel->hf = nullptr;
    return ares_hosts_search_ipaddr(channel, ARES_FALSE, "2001:DB8::1", &entry);
  });
  ares_destroy(channel);

  // With two addresses a failure could lose just one of them
  opts.hosts_path = const_cast<char *>(twofile.filename());
  ASSERT_EQ(ARES_SUCCESS,
            ares_init_options(&channel, &opts, ARES_OPT_HOSTS_FILE));
  ASSERT_EQ(ARES_SUCCESS,
            ares_hosts_search_host(channel, ARES_FALSE, "example.com", &entry));
  PtonCallerAllocFail("hosts entry", [&]() {
    struct ares_addrinfo *ai =
      (struct ares_addrinfo *)ares_malloc_zero(sizeof(*ai));
    if (ai == nullptr) {
      return ARES_ENOMEM;
    }
    ares_status_t status = ares_hosts_entry_to_addrinfo(
      entry, "example.com", AF_UNSPEC, 80, ARES_TRUE, ai);
    ares_freeaddrinfo(ai);
    return status;
  });
  ares_destroy(channel);
}

TEST_F(LibraryTest, PtonCallerAllocFailConfig)
{
  ares_channel_t *channel = nullptr;

  PtonCallerAllocFail("sortlist", []() {
    struct apattern *sortlist = nullptr;
    size_t           nsort    = 0;
    ares_status_t    status   = ares_parse_sortlist(
      &sortlist, &nsort, "130.155.160.0/255.255.240.0 2001:db8::/32");
    ares_free(sortlist);
    return status;
  });

  // As from resolv.conf, where an invalid server is ignored
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  PtonCallerAllocFail("servers", [&]() {
    ares_llist_t *servers = nullptr;
    ares_status_t status  = ares_sconfig_append_fromstr(
      channel, &servers, "1.2.3.4:53,[2001:db8::1]:53,dns://5.6.7.8:5353",
      ARES_TRUE);
    if (status == ARES_SUCCESS) {
      EXPECT_EQ((size_t)3, ares_llist_len(servers));
    }
    ares_llist_destroy(servers);
    return status;
  });
#ifdef CARES_USE_CRYPTO
  // The hostname is parsed as an address too, to refuse an IP literal
  PtonCallerAllocFail("tls server", [&]() {
    ares_llist_t *servers = nullptr;
    ares_status_t status  = ares_sconfig_append_fromstr(
      channel, &servers, "dns+tls://1.2.3.4?hostname=one.example", ARES_TRUE);
    if (status == ARES_SUCCESS) {
      EXPECT_EQ((size_t)1, ares_llist_len(servers));
    }
    ares_llist_destroy(servers);
    return status;
  });
#endif
  ares_destroy(channel);

  // Parsing normalizes the host, writing puts [ ] around an IPv6 address
  PtonCallerAllocFail("uri", []() {
    ares_uri_t   *uri    = nullptr;
    char         *out    = nullptr;
    ares_status_t status = ares_uri_parse(&uri, "dns://[2001:DB8::1]:53");
    if (status == ARES_SUCCESS) {
      status = ares_uri_write(&out, uri);
    }
    ares_free(out);
    ares_uri_destroy(uri);
    return status;
  });
}
#endif /* !CARES_SYMBOL_HIDING */

TEST_F(LibraryTest, HostsAddrInfoOneFamily)
{
  TempFile        hostsfile("1.2.3.4 example.com\n2001:db8::1 example.com\n");
  ares_channel_t *channel = nullptr;
  struct ares_options        opts;
  struct ares_addrinfo_hints hints;

  memset(&opts, 0, sizeof(opts));
  opts.hosts_path = const_cast<char *>(hostsfile.filename());
  opts.lookups    = const_cast<char *>("f");
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_init_options(&channel, &opts, ARES_OPT_HOSTS_FILE | ARES_OPT_LOOKUPS));
  memset(&hints, 0, sizeof(hints));
  // The address of the other family, first or last, is just skipped
  for (int family : { AF_INET, AF_INET6 }) {
    AddrInfoResult result;
    hints.ai_family = family;
    ares_getaddrinfo(channel, "example.com", nullptr, &hints, AddrInfoCallback,
                     &result);
    EXPECT_EQ(ARES_SUCCESS, result.status_) << family;
    std::stringstream ss;
    ss << result.ai_;
    EXPECT_EQ(family == AF_INET
                ? "{addr=[1.2.3.4]}"
                : "{addr=[[2001:0db8:0000:0000:0000:0000:0000:0001]]}",
              ss.str());
  }
  ares_destroy(channel);
}

// A hostname is not parsed as an IPv6 address, which would allocate, so asking
// for one takes as many allocations as asking for IPv4
TEST_F(LibraryTest, HostnameLookupNoIPv6Parse)
{
  ares_channel_t            *channel = nullptr;
  struct ares_options        opts;
  struct ares_addrinfo_hints hints;

  memset(&opts, 0, sizeof(opts));
  opts.hosts_path = const_cast<char *>("/does/not/exist");
  opts.lookups    = const_cast<char *>("f");
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_init_options(&channel, &opts, ARES_OPT_HOSTS_FILE | ARES_OPT_LOOKUPS));
  memset(&hints, 0, sizeof(hints));

  auto allocs = [&](int family) {
    hints.ai_family = family;
    // A failure still pending afterwards was past the last allocation
    for (int nth = 1; nth <= 64; nth++) {
      AddrInfoResult result;
      SetAllocFail(nth);
      ares_getaddrinfo(channel, "example.com", nullptr, &hints,
                       AddrInfoCallback, &result);
      bool pending = AllocFailPending();
      ClearFails();
      if (pending) {
        return nth - 1;
      }
    }
    return -1;
  };
  int ipv4 = allocs(AF_INET);
  EXPECT_GT(ipv4, 0);
  EXPECT_EQ(ipv4, allocs(AF_INET6));
  EXPECT_EQ(ipv4, allocs(AF_UNSPEC));
  ares_destroy(channel);
}

TEST_F(LibraryTest, FreeCorruptData) {
  // ares_free_data(p) expects that there is a type field and a marker
  // field in the memory before p.  Feed it incorrect versions of each.
  struct ares_data *data = (struct ares_data *)malloc(sizeof(struct ares_data));
  void* p = &(data->data);

  // Invalid type
  data->type = (ares_datatype)ARES_DATATYPE_LAST;
  data->mark = ARES_DATATYPE_MARK;
  ares_free_data(p);

  // Invalid marker
  data->type = (ares_datatype)ARES_DATATYPE_MX_REPLY;
  data->mark = ARES_DATATYPE_MARK + 1;
  ares_free_data(p);

  // Null pointer
  ares_free_data(nullptr);

  free(data);
}

TEST(LibraryInit, StrdupFailures) {
  EXPECT_EQ(ARES_SUCCESS, ares_library_init(ARES_LIB_INIT_ALL));
  char* copy = ares_strdup("string");
  EXPECT_NE(nullptr, copy);
  ares_free(copy);
  ares_library_cleanup();
}

TEST_F(LibraryTest, StrdupFailures) {
  SetAllocFail(1);
  char* copy = ares_strdup("string");
  EXPECT_EQ(nullptr, copy);
}

#ifndef WIN32
TEST_F(FileChannelTest, GetAddrInfoEnvHostsUnset)
{
  TempFile                   hostsfile("1.2.3.4 example.com");
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_ENVHOSTS | ARES_AI_NOSORT;

  /* With CARES_HOSTS unset, ARES_AI_ENVHOSTS falls back to the configured
   * hosts file rather than skipping the hosts file altogether */
  unsetenv("CARES_HOSTS");
  channel_->hosts_path = ares_strdup(hostsfile.filename());

  AddrInfoResult result = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{addr=[1.2.3.4]}", ss.str());
}

TEST_F(FileChannelTest, GetAddrInfoEnvHostsIgnoredWithNoEnv)
{
  TempFile                   envhosts("1.2.3.4 example.com");
  TempFile                   cfghosts("5.6.7.8 example.com");
  EnvValue                   with_env("CARES_HOSTS", envhosts.filename());
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_ENVHOSTS | ARES_AI_NOSORT;

  channel_->hosts_path  = ares_strdup(cfghosts.filename());
  channel_->flags      |= ARES_FLAG_NOENV;

  AddrInfoResult result = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{addr=[5.6.7.8]}", ss.str());
}

TEST_F(FileChannelTest, GetAddrInfoHostsPathCaseChange)
{
  TempFile    hostsfile("1.2.3.4 example.com");
  std::string variant = hostsfile.filename();
  size_t      pos     = variant.find_last_of('/');

  if (pos == std::string::npos) {
    pos = 0;
  } else {
    pos++;
  }
  ASSERT_LT(pos, variant.size());
  ASSERT_EQ('a', variant[pos]);
  variant[pos] = 'A';

  /* This scenario only exists on a case-sensitive filesystem. */
  if (access(variant.c_str(), F_OK) == 0) {
    GTEST_SKIP() << "filesystem is case-insensitive";
  }

  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_ENVHOSTS | ARES_AI_NOSORT;

  AddrInfoResult result1 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result1);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_SUCCESS, result1.status_);
  {
    std::stringstream ss;
    ss << result1.ai_;
    EXPECT_EQ("{addr=[1.2.3.4]}", ss.str());
  }

  /* Point CARES_HOSTS at a case variant that does not exist.  It is a
   * different pathname, so the cached entry must not be reused. */
  setenv("CARES_HOSTS", variant.c_str(), 1);
  AddrInfoResult result2 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result2);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result2.status_);
  EXPECT_EQ(nullptr, result2.ai_.get());
}

TEST_F(FileChannelTest, GetAddrInfoHostsReplacedWithOlderMtime)
{
  TempFile                   hostsfile("1.2.3.4 example.com");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_ENVHOSTS | ARES_AI_NOSORT;

  AddrInfoResult result1 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result1);
  Process();
  EXPECT_TRUE(result1.done_);
  {
    std::stringstream ss;
    ss << result1.ai_;
    EXPECT_EQ("{addr=[1.2.3.4]}", ss.str());
  }

  /* Replace the file with new content but an OLDER mtime, as produced by
   * tar -x, cp -p, package downgrades or backup restores. */
  {
    FILE          *fp = fopen(hostsfile.filename(), "w");
    struct timeval times[2];
    ASSERT_NE(nullptr, fp);
    fprintf(fp, "9.9.9.9 example.com");
    fclose(fp);
    gettimeofday(&times[0], NULL);
    times[0].tv_sec -= 3600;
    times[1]         = times[0];
    ASSERT_EQ(0, utimes(hostsfile.filename(), times));
  }

  AddrInfoResult result2 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result2);
  Process();
  EXPECT_TRUE(result2.done_);
  std::stringstream ss;
  ss << result2.ai_;
  EXPECT_EQ("{addr=[9.9.9.9]}", ss.str());
}

TEST_F(FileChannelTest, GetAddrInfoHostsReplacedWithSameMtime)
{
  TempFile                   hostsfile("1.2.3.4 example.com");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_ENVHOSTS | ARES_AI_NOSORT;

  /* Pin the mtime a couple of seconds in the past BEFORE the first lookup,
   * so the parse observes that mtime while the same-second re-parse
   * heuristic (parse time vs mtime) sees a fresh file and stays out of the
   * way. */
  struct timeval pinned[2];
  gettimeofday(&pinned[0], NULL);
  pinned[0].tv_sec -= 2;
  pinned[1]         = pinned[0];
  ASSERT_EQ(0, utimes(hostsfile.filename(), pinned));

  AddrInfoResult result1 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result1);
  Process();
  EXPECT_TRUE(result1.done_);
  {
    std::stringstream ss;
    ss << result1.ai_;
    EXPECT_EQ("{addr=[1.2.3.4]}", ss.str());
  }

  /* Replace the file with new content of a different length but the SAME
   * mtime, as produced by builds that normalize file times: on NixOS,
   * /etc/hosts is a symlink into the package store where every file
   * carries the same mtime, so pointing the symlink at a new store path
   * changes nothing an mtime-only check can see.  The mtime is pinned
   * back to the exact value the cache observed, so only the size/inode
   * identity can catch the replacement. */
  {
    FILE *fp = fopen(hostsfile.filename(), "w");
    ASSERT_NE(nullptr, fp);
    fprintf(fp, "10.11.12.13 example.com");
    fclose(fp);
    ASSERT_EQ(0, utimes(hostsfile.filename(), pinned));
  }

  AddrInfoResult result2 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result2);
  Process();
  EXPECT_TRUE(result2.done_);
  std::stringstream ss;
  ss << result2.ai_;
  EXPECT_EQ("{addr=[10.11.12.13]}", ss.str());

  /* Swap in a different file of the same length and the same mtime, as a
   * symlink retarget or atomic rename does, so only the inode differs. */
  {
    std::string newfile = std::string(hostsfile.filename()) + ".new";
    FILE       *fp      = fopen(newfile.c_str(), "w");
    ASSERT_NE(nullptr, fp);
    fprintf(fp, "10.11.12.14 example.com");
    fclose(fp);
    ASSERT_EQ(0, utimes(newfile.c_str(), pinned));
    ASSERT_EQ(0, rename(newfile.c_str(), hostsfile.filename()));
  }

  AddrInfoResult result3 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result3);
  Process();
  EXPECT_TRUE(result3.done_);
  std::stringstream ss3;
  ss3 << result3.ai_;
  EXPECT_EQ("{addr=[10.11.12.14]}", ss3.str());
}

TEST_F(FileChannelTest, GetAddrInfoHostsFutureMtimeHitsCache)
{
  TempFile                   hostsfile("1.2.3.4 example.com");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_ENVHOSTS | ARES_AI_NOSORT;

  /* Give the file an mtime a day in the future, as a clock that was set
   * after the file was written or a preserved timestamp does.  The file is
   * not modified after that, so every lookup should hit the cache. */
  struct timeval future[2];
  gettimeofday(&future[0], NULL);
  future[0].tv_sec += 24 * 60 * 60;
  future[1]         = future[0];
  ASSERT_EQ(0, utimes(hostsfile.filename(), future));

  AddrInfoResult result1 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result1);
  Process();
  EXPECT_TRUE(result1.done_);
  {
    std::stringstream ss;
    ss << result1.ai_;
    EXPECT_EQ("{addr=[1.2.3.4]}", ss.str());
  }

  /* Rewrite the file in place with contents of the same length and put the
   * same future mtime back: same inode, size and mtime, in the same second
   * as the parse.  The identity is unchanged, so the cache must answer with
   * the contents it parsed first instead of re-reading the file.  Before
   * the fix the future mtime compared as "modified after parse" on every
   * lookup and the file was re-read, returning 5.6.7.8 here. */
  {
    FILE *fp = fopen(hostsfile.filename(), "w");
    ASSERT_NE(nullptr, fp);
    fprintf(fp, "5.6.7.8 example.com");
    fclose(fp);
    ASSERT_EQ(0, utimes(hostsfile.filename(), future));
  }

  AddrInfoResult result2 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result2);
  Process();
  EXPECT_TRUE(result2.done_);
  std::stringstream ss;
  ss << result2.ai_;
  EXPECT_EQ("{addr=[1.2.3.4]}", ss.str());
}

TEST_F(FileChannelTest, GetAddrInfoHostsEmptiedInPlace)
{
  TempFile                   hostsfile("1.2.3.4 example.com");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_ENVHOSTS | ARES_AI_NOSORT;

  /* Pin the mtime a couple of seconds in the past before the first lookup,
   * so the same-second re-parse heuristic stays out of the way, then empty
   * the file in place and put the mtime back: only the size can catch it,
   * and a size of zero must still count as a real value. */
  struct timeval pinned[2];
  gettimeofday(&pinned[0], NULL);
  pinned[0].tv_sec -= 2;
  pinned[1]         = pinned[0];
  ASSERT_EQ(0, utimes(hostsfile.filename(), pinned));

  AddrInfoResult result1 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result1);
  Process();
  EXPECT_TRUE(result1.done_);
  {
    std::stringstream ss;
    ss << result1.ai_;
    EXPECT_EQ("{addr=[1.2.3.4]}", ss.str());
  }

  {
    FILE *fp = fopen(hostsfile.filename(), "w");
    ASSERT_NE(nullptr, fp);
    fclose(fp);
    ASSERT_EQ(0, utimes(hostsfile.filename(), pinned));
  }

  AddrInfoResult result2 = {};
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback,
                   &result2);
  Process();
  EXPECT_TRUE(result2.done_);
  /* The channel is files only and the emptied hosts file no longer holds the
   * name, so the lookup must fail instead of answering the stale address. */
  EXPECT_NE(ARES_SUCCESS, result2.status_);
}
#endif

TEST_F(FileChannelTest, GetAddrInfoHostsPositive) {
  TempFile hostsfile("1.2.3.4 example.com  \n"
                     "  2.3.4.5\tgoogle.com   www.google.com\twww2.google.com\n"
                     "#comment\n"
                     "4.5.6.7\n"
                     "1.3.5.7  \n"
                     "::1    ipv6.com");
  EnvValue with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  AddrInfoResult result = {};
  hints.ai_family = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{example.com addr=[1.2.3.4]}", ss.str());
}

TEST_F(FileChannelTest, GetAddrInfoHostsSpaces) {
  TempFile hostsfile("1.2.3.4 example.com  \n"
                     "  2.3.4.5\tgoogle.com   www.google.com\twww2.google.com\n"
                     "#comment\n"
                     "4.5.6.7\n"
                     "1.3.5.7  \n"
                     "::1    ipv6.com");
  EnvValue with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  AddrInfoResult result = {};
  hints.ai_family = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "google.com", NULL, &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{www.google.com->google.com, www2.google.com->google.com addr=[2.3.4.5]}", ss.str());
}

TEST_F(FileChannelTest, GetAddrInfoHostsByALias) {
  TempFile hostsfile("1.2.3.4 example.com  \n"
                     "  2.3.4.5\tgoogle.com   www.google.com\twww2.google.com\n"
                     "#comment\n"
                     "4.5.6.7\n"
                     "1.3.5.7  \n"
                     "::1    ipv6.com");
  EnvValue with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  AddrInfoResult result = {};
  hints.ai_family = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "www2.google.com", NULL, &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{www.google.com->google.com, www2.google.com->google.com addr=[2.3.4.5]}", ss.str());
}

TEST_F(FileChannelTest, GetAddrInfoHostsIPV6) {
  TempFile hostsfile("1.2.3.4 example.com  \n"
                     "  2.3.4.5\tgoogle.com   www.google.com\twww2.google.com\n"
                     "#comment\n"
                     "4.5.6.7\n"
                     "1.3.5.7  \n"
                     "::1    ipv6.com");
  EnvValue with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  AddrInfoResult result = {};
  hints.ai_family = AF_INET6;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "ipv6.com", NULL, &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{ipv6.com addr=[[0000:0000:0000:0000:0000:0000:0000:0001]]}", ss.str());
}

// Regression for #1049: hostnames merged into a single entry only because they
// share an ip address must not leak each other's *other* addresses (forward
// lookup) or appear as each other's aliases (address-scoped cnames).  Here
// mullvad-no-svg shares 10.124.2.38 with mullvad-no (which drags in the whole
// group), but must resolve to only 10.124.2.38, and mullvad-no-osl (no shared
// address) must not be reported as an alias.
TEST_F(FileChannelTest, GetAddrInfoHostsSharedIPNoLeak)
{
  TempFile                   hostsfile("10.124.0.6   mullvad-no\n"
                                       "10.124.0.108 mullvad-no\n"
                                       "10.124.2.38  mullvad-no\n"
                                       "10.124.0.6   mullvad-no-osl\n"
                                       "10.124.0.108 mullvad-no-osl\n"
                                       "10.124.2.38  mullvad-no-svg\n");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints  = { 0, 0, 0, 0 };
  AddrInfoResult             result = {};
  hints.ai_family                   = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "mullvad-no-svg", NULL, &hints, AddrInfoCallback,
                   &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{mullvad-no-svg->mullvad-no addr=[10.124.2.38]}", ss.str());
}

// The legitimate multi-address case still returns all of a hostname's own
// addresses (mullvad-no genuinely has three).
TEST_F(FileChannelTest, GetAddrInfoHostsMultiAddressPreserved)
{
  TempFile                   hostsfile("10.124.0.6   mullvad-no\n"
                                       "10.124.0.108 mullvad-no\n"
                                       "10.124.2.38  mullvad-no\n"
                                       "10.124.0.6   mullvad-no-osl\n"
                                       "10.124.0.108 mullvad-no-osl\n"
                                       "10.124.2.38  mullvad-no-svg\n");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints  = { 0, 0, 0, 0 };
  AddrInfoResult             result = {};
  hints.ai_family                   = AF_INET;
  hints.ai_flags                    = ARES_AI_NOSORT | ARES_AI_ENVHOSTS;
  ares_getaddrinfo(channel_, "mullvad-no", NULL, &hints, AddrInfoCallback,
                   &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{addr=[10.124.0.6], addr=[10.124.0.108], addr=[10.124.2.38]}",
            ss.str());
}

// Regression for #1049: a "bridge" line whose ip already belongs to one
// hostname and whose hostname already belongs to another must NOT drop the
// address.  Here mullvad-no-svg appears with 10.124.2.38 and with 10.64.0.1
// (a line that also lists mullvad).  Both addresses must be returned; the old
// merged store silently dropped 10.64.0.1.
TEST_F(FileChannelTest, GetAddrInfoHostsBridgeFallback)
{
  TempFile                   hostsfile("10.64.0.1 mullvad\n"
                                       "10.124.2.38 mullvad-no-svg\n"
                                       "10.64.0.1 mullvad-no-svg\n");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints  = { 0, 0, 0, 0 };
  AddrInfoResult             result = {};
  hints.ai_family                   = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "mullvad-no-svg", NULL, &hints, AddrInfoCallback,
                   &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{mullvad->mullvad-no-svg addr=[10.124.2.38], addr=[10.64.0.1]}",
            ss.str());
}

// A shared ip chains hostnames together, but a forward lookup must return only
// the addresses the queried name actually appeared with.  c shares 1.1.1.1
// with a (which owns only 1.1.1.1) and has its own 3.3.3.3; b's 2.2.2.2 must
// not leak in.
TEST_F(FileChannelTest, GetAddrInfoHostsChain)
{
  TempFile                   hostsfile("1.1.1.1 a\n"
                                       "2.2.2.2 b\n"
                                       "1.1.1.1 c\n"
                                       "3.3.3.3 c\n");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints  = { 0, 0, 0, 0 };
  AddrInfoResult             result = {};
  hints.ai_family                   = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "c", NULL, &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{c->a addr=[1.1.1.1], addr=[3.3.3.3]}", ss.str());
}

// A hostname sharing an ip with a multi-family host must not inherit the other
// host's address of a different family.  other shares 192.168.1.1 with host,
// but host's 2620:1234::1 must not appear in an AF_UNSPEC lookup of other.
TEST_F(FileChannelTest, GetAddrInfoHostsMixedFamilyNoLeak)
{
  TempFile                   hostsfile("192.168.1.1 host\n"
                                       "2620:1234::1 host\n"
                                       "192.168.1.1 other\n");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints  = { 0, 0, 0, 0 };
  AddrInfoResult             result = {};
  hints.ai_family                   = AF_UNSPEC;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "other", NULL, &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{other->host addr=[192.168.1.1]}", ss.str());
}

// Hostnames are matched case-insensitively, so FooBar and foobar are the same
// name and FOOBAR resolves to both of their addresses.
TEST_F(FileChannelTest, GetAddrInfoHostsCaseInsensitive)
{
  TempFile                   hostsfile("1.1.1.1 FooBar\n"
                                       "2.2.2.2 foobar\n");
  EnvValue                   with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints  = { 0, 0, 0, 0 };
  AddrInfoResult             result = {};
  hints.ai_family                   = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "FOOBAR", NULL, &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.ai_;
  EXPECT_EQ("{FooBar addr=[1.1.1.1], addr=[2.2.2.2]}", ss.str());
}

// A '#' starts a comment even when it directly follows a hostname, as in
// glibc.  The name before it is kept and the words after it are not names.
TEST_F(LibraryTest, GetHostByNameHostsAttachedComment)
{
  TempFile            hostsfile("10.0.0.1 foo#note bar\n"
                                "10.0.0.2 baz qux#\n"
                                "10.0.0.3#note quux\n"
                                "10.0.0.4 last\n");
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  char                lookups[] = "f";
  memset(&opts, 0, sizeof(opts));
  opts.hosts_path = strdup(hostsfile.filename());
  opts.lookups    = lookups;
  EXPECT_EQ(ARES_SUCCESS,
            ares_init_options(&channel, &opts,
                              ARES_OPT_HOSTS_FILE | ARES_OPT_LOOKUPS));
  free(opts.hosts_path);

  const std::vector<std::pair<std::string, std::string>> found = {
    { "foo",  "{'foo' aliases=[] addrs=[10.0.0.1]}"    },
    { "qux",  "{'baz' aliases=[qux] addrs=[10.0.0.2]}" },
    { "last", "{'last' aliases=[] addrs=[10.0.0.4]}"   },
  };
  for (const auto &entry : found) {
    HostResult result;
    ares_gethostbyname(channel, entry.first.c_str(), AF_INET, HostCallback,
                       &result);
    ProcessWork(channel, NoExtraFDs, nullptr);
    EXPECT_TRUE(result.done_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ(entry.second, ss.str()) << entry.first;
  }

  for (const char *name : { "bar", "note", "quux" }) {
    HostResult result;
    ares_gethostbyname(channel, name, AF_INET, HostCallback, &result);
    ProcessWork(channel, NoExtraFDs, nullptr);
    EXPECT_TRUE(result.done_);
    // The status of a miss on a files-only channel is not what is tested here.
    EXPECT_NE(ARES_SUCCESS, result.status_) << name;
  }

  ares_destroy(channel);
}

TEST_F(LibraryTest, GetHostByAddrEmptyLookups)
{
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  char                lookups[] = "";
  memset(&opts, 0, sizeof(opts));
  opts.lookups = lookups;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, ARES_OPT_LOOKUPS));

  struct in_addr addr;
  ares_inet_pton(AF_INET, "192.0.2.1", &addr);
  HostResult result;
  ares_gethostbyaddr(channel, &addr, sizeof(addr), AF_INET, HostCallback,
                     &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
  ares_destroy(channel);
}

TEST_F(DefaultChannelTest, GetHostByAddrLookupAllocFailure)
{
  struct in_addr addr;
  HostResult     result;
  ares_inet_pton(AF_INET, "192.0.2.1", &addr);

  // Fail the allocation of the lookup order buffer.
  SetAllocFail(2);
  ares_gethostbyaddr(channel_, &addr, sizeof(addr), AF_INET, HostCallback,
                     &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOMEM, result.status_);
}

// Reverse lookup (ares_gethostbyaddr) is address-scoped: only the names that
// appeared with the queried address, and only that address.  a (which only
// shares 1.1.1.1 with b) must not appear when reverse-resolving 2.2.2.2.
// gethostbyaddr uses use_env=FALSE, so configure the hosts file via
// ARES_OPT_HOSTS_FILE on a private channel.
TEST_F(LibraryTest, GetHostByAddrHostsFile)
{
  TempFile            hostsfile("1.1.1.1 a\n"
                                "1.1.1.1 b\n"
                                "2.2.2.2 b\n"
                                "2.2.2.2 c\n");
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  opts.hosts_path = strdup(hostsfile.filename());
  int optmask     = ARES_OPT_HOSTS_FILE;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  free(opts.hosts_path);

  struct in_addr addr;
  ares_inet_pton(AF_INET, "2.2.2.2", &addr);
  HostResult result;
  ares_gethostbyaddr(channel, &addr, sizeof(addr), AF_INET, HostCallback,
                     &result);
  ProcessWork(channel, NoExtraFDs, nullptr);
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'b' aliases=[c] addrs=[2.2.2.2]}", ss.str());

  ares_destroy(channel);
}

// Forward lookup via ares_gethostbyname (also use_env=FALSE, private channel).
// c only appeared with 2.2.2.2; b's other address 1.1.1.1 must not leak.  The
// canonical name is the first file-order name that shares the address (b).
TEST_F(LibraryTest, GetHostByNameHostsFile)
{
  TempFile            hostsfile("1.1.1.1 a\n"
                                "1.1.1.1 b\n"
                                "2.2.2.2 b\n"
                                "2.2.2.2 c\n");
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  opts.hosts_path = strdup(hostsfile.filename());
  int optmask     = ARES_OPT_HOSTS_FILE;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  free(opts.hosts_path);

  HostResult result;
  ares_gethostbyname(channel, "c", AF_INET, HostCallback, &result);
  ProcessWork(channel, NoExtraFDs, nullptr);
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'b' aliases=[c] addrs=[2.2.2.2]}", ss.str());

  ares_destroy(channel);
}

#ifndef CARES_SYMBOL_HIDING
TEST_F(LibraryTest, SconfigFromStrIgnoreInvalidOom)
{
  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, nullptr, 0));

  bool succeeded = false;
  for (int ii = 1; ii <= 64 && !succeeded; ii++) {
    ares_llist_t *slist = nullptr;
    ClearFails();
    SetAllocFail(ii);
    ares_status_t status = ares_sconfig_append_fromstr(
      channel, &slist, "dns://8.8.8.8:53?tcpport=5353", ARES_TRUE);
    ClearFails();
    EXPECT_TRUE(status == ARES_ENOMEM || status == ARES_SUCCESS) << ii;
    if (status == ARES_SUCCESS) {
      // Invalid servers may be ignored, but OOM must not drop a valid server.
      EXPECT_EQ(1u, ares_llist_len(slist)) << ii;
      succeeded = true;
    }
    ares_llist_destroy(slist);
  }
  EXPECT_TRUE(succeeded);
  ares_destroy(channel);
}

static bool IsLocalhost(const char *name)
{
  ares_bool_t is_localhost = ARES_TRUE;
  EXPECT_EQ(ARES_SUCCESS, ares_is_localhost(name, &is_localhost));
  return is_localhost == ARES_TRUE;
}

TEST_F(LibraryTest, IsLocalhostTrailingDot)
{
  EXPECT_TRUE(IsLocalhost("localhost"));
  EXPECT_TRUE(IsLocalhost("localhost."));
  EXPECT_TRUE(IsLocalhost("FOO.LOCALHOST."));
  EXPECT_TRUE(IsLocalhost("LOCALHOST."));
  EXPECT_FALSE(IsLocalhost("localhost.."));
  EXPECT_FALSE(IsLocalhost("foo.localhost.."));
  EXPECT_FALSE(IsLocalhost("notlocalhost."));
  EXPECT_FALSE(IsLocalhost("xlocalhost"));
  EXPECT_FALSE(IsLocalhost("localhost.com"));
  EXPECT_FALSE(IsLocalhost("localhost.example."));
  EXPECT_FALSE(IsLocalhost(""));
  EXPECT_FALSE(IsLocalhost("."));
  EXPECT_FALSE(IsLocalhost(NULL));
}

// The query writer decodes escapes (RFC 1035 5.1), so the check must too
TEST_F(LibraryTest, IsLocalhostEscaped)
{
  EXPECT_TRUE(IsLocalhost("\\108ocalhost"));
  EXPECT_TRUE(IsLocalhost("\\108ocalhost."));
  EXPECT_TRUE(IsLocalhost("localhos\\116"));
  EXPECT_TRUE(IsLocalhost("\\LOCALHOST"));
  EXPECT_TRUE(IsLocalhost("app.\\108ocalhost"));
  EXPECT_TRUE(IsLocalhost("a\\.b.localhos\\116."));
  EXPECT_FALSE(IsLocalhost("\\108ocalhost.com"));
  EXPECT_FALSE(IsLocalhost("x\\108ocalhost"));
  EXPECT_FALSE(IsLocalhost("localhost\\."));
  EXPECT_FALSE(IsLocalhost("\\108ocalhost.."));
  /* Single label "x.localhost", sent as is: not a localhost name */
  EXPECT_FALSE(IsLocalhost("x\\.localhost"));
  EXPECT_FALSE(IsLocalhost("x\\.localhost."));
  EXPECT_FALSE(IsLocalhost("app.x\\.localhost"));
}

TEST_F(LibraryTest, IsLocalhostEscapedAllocFail)
{
  ares_bool_t is_localhost = ARES_FALSE;
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_is_localhost("\\108ocalhost", &is_localhost));
  EXPECT_EQ(ARES_FALSE, is_localhost);
  /* Names without escapes never allocate */
  SetAllocFail(1);
  EXPECT_EQ(ARES_SUCCESS, ares_is_localhost("localhost", &is_localhost));
  EXPECT_EQ(ARES_TRUE, is_localhost);
  ClearFails();
}
#endif /* !CARES_SYMBOL_HIDING */

struct LocalhostHostsCase {
  const char              *name;
  const char              *hosts;
  int                      family;
  const char              *canonical;
  std::vector<std::string> addresses;
  bool                     discarded_names;
};

static void PrintTo(const LocalhostHostsCase &c, std::ostream *os)
{
  *os << c.name << " family=" << c.family << " hosts=\""
      << (c.hosts ? c.hosts : "(missing)") << "\"";
}

class LocalhostHostsTest
  : public LibraryTest,
    public ::testing::WithParamInterface<LocalhostHostsCase> {
public:
  LocalhostHostsTest() : hostsfile_(GetParam().hosts ? GetParam().hosts : "")
  {
  }

  void SetUp() override
  {
    struct ares_options opts       = {};
    std::string         hosts_path = hostsfile_.filename();
    if (GetParam().hosts == nullptr) {
      hosts_path += ".missing";
    }
    opts.hosts_path = const_cast<char *>(hosts_path.c_str());
    ASSERT_EQ(ARES_SUCCESS,
              ares_init_options(&channel_, &opts, ARES_OPT_HOSTS_FILE));
  }

  void TearDown() override
  {
    ares_destroy(channel_);
  }

  std::vector<std::string> ExpectedAddresses(int filter = AF_UNSPEC)
  {
    std::vector<std::string> addresses;
    for (const auto &ip : GetParam().addresses) {
      unsigned char addr[16];
      int family = ip.find(':') == std::string::npos ? AF_INET : AF_INET6;
      if (filter != AF_UNSPEC && filter != family) {
        continue;
      }
      EXPECT_EQ(1, ares_inet_pton(family, ip.c_str(), addr));
      addresses.push_back(AddressToString(addr, family == AF_INET ? 4 : 16));
    }
    return addresses;
  }

  void CheckHost(const HostEnt &host)
  {
    EXPECT_EQ(GetParam().canonical, host.name_);
    if (GetParam().discarded_names) {
      EXPECT_TRUE(host.aliases_.empty());
    }
    if (GetParam().family != AF_UNSPEC) {
      EXPECT_EQ(GetParam().family, host.addrtype_);
    }
    EXPECT_TRUE(host.addrtype_ == AF_INET || host.addrtype_ == AF_INET6);
    EXPECT_EQ(ExpectedAddresses(host.addrtype_), host.addrs_);
    EXPECT_FALSE(host.addrs_.empty());
  }

protected:
  TempFile        hostsfile_;
  ares_channel_t *channel_ = nullptr;
};

TEST_P(LocalhostHostsTest, GetAddrInfo)
{
  struct ares_addrinfo_hints hints = {};
  hints.ai_family                  = GetParam().family;
  hints.ai_flags                   = ARES_AI_CANONNAME | ARES_AI_NOSORT;
  AddrInfoResult result            = {};
  ares_getaddrinfo(channel_, GetParam().name, "1234", &hints, AddrInfoCallback,
                   &result);
  ProcessWork(channel_, NoExtraFDs, nullptr);
  ASSERT_TRUE(result.done_);
  ASSERT_EQ(ARES_SUCCESS, result.status_);
  ASSERT_NE(nullptr, result.ai_);
  ASSERT_NE(nullptr, result.ai_->cnames);
  EXPECT_STREQ(GetParam().canonical, result.ai_->cnames->name);
  if (GetParam().discarded_names) {
    EXPECT_EQ(nullptr, result.ai_->cnames->alias);
    EXPECT_EQ(nullptr, result.ai_->cnames->next);
  }
  std::vector<std::string> addresses;
  for (auto *node = result.ai_->nodes; node; node = node->ai_next) {
    if (node->ai_family == AF_INET) {
      auto *addr = reinterpret_cast<struct sockaddr_in *>(node->ai_addr);
      EXPECT_EQ(1234, ntohs(addr->sin_port));
      addresses.push_back(AddressToString(&addr->sin_addr, 4));
    } else {
      ASSERT_EQ(AF_INET6, node->ai_family);
      auto *addr = reinterpret_cast<struct sockaddr_in6 *>(node->ai_addr);
      EXPECT_EQ(1234, ntohs(addr->sin6_port));
      addresses.push_back(AddressToString(&addr->sin6_addr, 16));
    }
  }
  auto expected = ExpectedAddresses();
  std::sort(addresses.begin(), addresses.end());
  std::sort(expected.begin(), expected.end());
  EXPECT_EQ(expected, addresses);
}

TEST_P(LocalhostHostsTest, GetHostByName)
{
  HostResult result;
  ares_gethostbyname(channel_, GetParam().name, GetParam().family, HostCallback,
                     &result);
  ProcessWork(channel_, NoExtraFDs, nullptr);
  ASSERT_TRUE(result.done_);
  ASSERT_EQ(ARES_SUCCESS, result.status_);
  CheckHost(result.host_);
}

TEST_P(LocalhostHostsTest, GetHostByNameFile)
{
  struct hostent *host = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_gethostbyname_file(channel_, GetParam().name,
                                                  GetParam().family, &host));
  EXPECT_NE(nullptr, host);
  if (host) {
    CheckHost(HostEnt(host));
  }
  ares_free_hostent(host);
}

INSTANTIATE_TEST_SUITE_P(
  HostsFile, LocalhostHostsTest,
  ::testing::Values(
    LocalhostHostsCase{
      "localhost",
      nullptr,
      AF_INET,
      "localhost",
      { "127.0.0.1" },
      false
},
    LocalhostHostsCase{ "localhost",
                        nullptr,
                        AF_INET6,
                        "localhost",
                        { "::1" },
                        false },
    /* Escapes are decoded before the localhost check, as when writing a query
     * (RFC 1035 5.1) */
    LocalhostHostsCase{ "\\108ocalhost",
                        nullptr,
                        AF_INET,
                        "\\108ocalhost",
                        { "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "app.localhos\\116",
                        "",
                        AF_UNSPEC,
                        "app.localhos\\116",
                        { "::1", "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        nullptr,
                        AF_UNSPEC,
                        "localhost",
                        { "::1", "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "192.0.2.10 localhost\n",
                        AF_INET,
                        "localhost",
                        { "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "2001:db8::10 localhost\n",
                        AF_INET6,
                        "localhost",
                        { "::1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "192.0.2.10 localhost\n2001:db8::10 localhost\n",
                        AF_UNSPEC,
                        "localhost",
                        { "::1", "127.0.0.1" },
                        false },
    LocalhostHostsCase{
      "app.localhost",
      "192.0.2.10 app.localhost\n2001:db8::10 app.localhost\n",
      AF_UNSPEC,
      "app.localhost",
      { "::1", "127.0.0.1" },
      false },
    LocalhostHostsCase{ "app.localhost",
                        "127.0.0.2 app.localhost\n",
                        AF_INET,
                        "app.localhost",
                        { "127.0.0.2" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "127.0.0.1 localhost.localdomain localhost\n",
                        AF_INET,
                        "localhost.localdomain",
                        { "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "::1 localhost.localdomain localhost\n",
                        AF_INET6,
                        "localhost.localdomain",
                        { "::1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "",
                        AF_INET,
                        "localhost",
                        { "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "",
                        AF_INET6,
                        "localhost",
                        { "::1" },
                        false },
    LocalhostHostsCase{ "localhost",
                        "127.0.0.2 localhost\n",
                        AF_INET6,
                        "localhost",
                        { "::1" },
                        false },
    LocalhostHostsCase{
      "app.localhost",
      "192.0.2.10 app.localhost\n127.0.0.2 app.localhost\n"
      "127.255.255.254 app.localhost\n128.0.0.1 app.localhost\n"
      "126.255.255.255 app.localhost\n",
      AF_INET,
      "app.localhost",
      { "127.0.0.2", "127.255.255.254" },
      false },
    LocalhostHostsCase{ "app.localhost",
                        "2001:db8::10 app.localhost\n::1 app.localhost\n"
                        "::ffff:127.0.0.1 app.localhost\n",
                        AF_INET6,
                        "app.localhost",
                        { "::1" },
                        false },
    LocalhostHostsCase{ "app.localhost",
                        "127.0.0.2 app.localhost\n",
                        AF_UNSPEC,
                        "app.localhost",
                        { "127.0.0.2", "::1" },
                        false },
    LocalhostHostsCase{
      "localhost",
      "192.0.2.10 attacker.example localhost rejected.example\n",
      AF_INET,
      "localhost",
      { "127.0.0.1" },
      true },
    LocalhostHostsCase{
      "localhost",
      "2001:db8::10 attacker.example localhost rejected.example\n",
      AF_INET6,
      "localhost",
      { "::1" },
      true },
    LocalhostHostsCase{
      "localhost",
      "192.0.2.10 attacker.example localhost rejected.example\n"
      "2001:db8::10 attacker.example localhost rejected.example\n",
      AF_UNSPEC,
      "localhost",
      { "::1", "127.0.0.1" },
      true },
    LocalhostHostsCase{ "localhost.",
                        "192.0.2.10 localhost.\n",
                        AF_INET,
                        "localhost.",
                        { "127.0.0.1" },
                        false },
    LocalhostHostsCase{
      "app.localhost.",
      "192.0.2.10 app.localhost.\n2001:db8::10 app.localhost.\n",
      AF_UNSPEC,
      "app.localhost.",
      { "::1", "127.0.0.1" },
      false },
    LocalhostHostsCase{ "localhost.",
                        nullptr,
                        AF_UNSPEC,
                        "localhost.",
                        { "::1", "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "app.localhost.",
                        "192.0.2.10 app.localhost\n",
                        AF_INET,
                        "app.localhost.",
                        { "127.0.0.1" },
                        false },
    LocalhostHostsCase{ "example.com",
                        "192.0.2.10 example.com\n",
                        AF_INET,
                        "example.com",
                        { "192.0.2.10" },
                        false }));

TEST_F(FileChannelTest, GetAddrInfoInvalidService) {
  TempFile hostsfile("1.2.3.4 example.com");
  EnvValue with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints{};
  AddrInfoResult result{};
  hints.ai_family = AF_INET;
  hints.ai_flags = ARES_AI_CANONNAME | ARES_AI_ENVHOSTS | ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "example.com", "invalid", &hints, AddrInfoCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(result.status_, ARES_ESERVICE);
}

TEST_F(FileChannelTest, GetAddrInfoAllocFail) {
  TempFile hostsfile("1.2.3.4 example.com alias1 alias2\n");
  EnvValue with_env("CARES_HOSTS", hostsfile.filename());
  struct ares_addrinfo_hints hints;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;

  // Fail a variety of different memory allocations, and confirm
  // that the operation either fails with ENOMEM or succeeds
  // with the expected result.
  const int kCount = 34;
  AddrInfoResult results[kCount];
  for (int ii = 1; ii <= kCount; ii++) {
    AddrInfoResult* result = &(results[ii - 1]);
    ClearFails();
    SetAllocFail(ii);
    ares_getaddrinfo(channel_, "example.com", NULL, &hints, AddrInfoCallback, result);
    Process();
    EXPECT_TRUE(result->done_);
    if (result->status_ == ARES_SUCCESS) {
      std::stringstream ss;
      ss << result->ai_;
      EXPECT_EQ("{alias1->example.com, alias2->example.com addr=[1.2.3.4]}", ss.str()) << " failed alloc #" << ii;
      if (verbose) std::cerr << "Succeeded despite failure of alloc #" << ii << std::endl;
    }
  }
}

static ares_channel_t *InitHostsChannel(const char *lookups,
                                        const char *hosts_path,
                                        bool        clear_servers = false)
{
  ares_channel_t     *ch = nullptr;
  struct ares_options opts;
  int                 optmask = ARES_OPT_LOOKUPS;
  memset(&opts, 0, sizeof(opts));
  opts.lookups = strdup(lookups);
  if (hosts_path != nullptr) {
    opts.hosts_path  = strdup(hosts_path);
    optmask         |= ARES_OPT_HOSTS_FILE;
  }
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&ch, &opts, optmask));
  free(opts.lookups);
  free(opts.hosts_path);
  if (ch != nullptr && clear_servers) {
    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(ch, ""));
  }
  return ch;
}

TEST_F(LibraryTest, GetAddrInfoFilesOnlyAndEmptyLookupsNotFound)
{
  TempFile                   hostsfile("192.0.2.1 present.example alias1\n");
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;

  {
    ares_channel_t *ch = InitHostsChannel("f", hostsfile.filename());
    ASSERT_NE(nullptr, ch);

    AddrInfoResult missing_ai = {};
    ares_getaddrinfo(ch, "missing.example", NULL, &hints, AddrInfoCallback,
                     &missing_ai);
    EXPECT_TRUE(missing_ai.done_);
    EXPECT_EQ(ARES_ENOTFOUND, missing_ai.status_);

    HostResult missing_host;
    ares_gethostbyname(ch, "missing.example", AF_INET, HostCallback,
                       &missing_host);
    EXPECT_TRUE(missing_host.done_);
    EXPECT_EQ(ARES_ENOTFOUND, missing_host.status_);

    ares_destroy(ch);
  }

  {
    ares_channel_t *empty_ch = InitHostsChannel("", nullptr);
    ASSERT_NE(nullptr, empty_ch);

    AddrInfoResult empty_res = {};
    ares_getaddrinfo(empty_ch, "missing.example", NULL, &hints,
                     AddrInfoCallback, &empty_res);
    EXPECT_TRUE(empty_res.done_);
    EXPECT_EQ(ARES_ENOTFOUND, empty_res.status_);

    ares_destroy(empty_ch);
  }
}

TEST_F(LibraryTest, FileLookupOOMPropagates)
{
  TempFile hostsfile("192.0.2.1 present.example alias1\n");
  /* Backdate the hosts file so ares_hosts_expired()'s same-second re-parse
   * check does not invalidate the cache after the warm-up lookup. */
  ASSERT_EQ(0, SetFileMtime(hostsfile.filename(), time(NULL) - 10));

  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;
  hints.ai_flags                   = ARES_AI_CANONNAME;

  struct in_addr addr4;
  ares_inet_pton(AF_INET, "192.0.2.1", &addr4);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr   = addr4;

  /* Pre-load the hosts file once per channel so the sweeps below only cover
   * the lookup itself and stay well within SetAllocFail()'s 64-alloc limit. */
  {
    ares_channel_t *ch = InitHostsChannel("f", hostsfile.filename());
    ASSERT_NE(nullptr, ch);

    AddrInfoResult warmup = {};
    ares_getaddrinfo(ch, "present.example", NULL, &hints, AddrInfoCallback,
                     &warmup);
    EXPECT_TRUE(warmup.done_);
    EXPECT_EQ(ARES_SUCCESS, warmup.status_);

    /* OOM during localhost file/fallback lookup must report ARES_ENOMEM, not
     * ARES_ECONNREFUSED. */
    int lh_ok_at = 0;
    for (int ii = 1; ii <= 64 && lh_ok_at == 0; ii++) {
      AddrInfoResult lh_res = {};
      ClearFails();
      SetAllocFail(ii);
      ares_getaddrinfo(ch, "localhost", NULL, &hints, AddrInfoCallback,
                       &lh_res);
      ClearFails();
      EXPECT_TRUE(lh_res.done_);
      if (lh_res.status_ == ARES_SUCCESS) {
        lh_ok_at = ii;
      } else {
        EXPECT_EQ(ARES_ENOMEM, lh_res.status_) << "localhost alloc #" << ii;
      }
    }
    if (verbose) {
      std::cerr << "localhost first succeeded at alloc #" << lh_ok_at
                << std::endl;
    }
    EXPECT_GT(lh_ok_at, 1);
    EXPECT_LT(lh_ok_at, 40);

    /* Reverse hosts-file lookup OOM in ares_getnameinfo() must propagate
     * ARES_ENOMEM instead of degrading to a numeric IP via ARES_ENOTFOUND. */
    int ni_ok_at = 0;
    for (int ii = 1; ii <= 64 && ni_ok_at == 0; ii++) {
      NameInfoResult ni_res = {};
      ClearFails();
      SetAllocFail(ii);
      ares_getnameinfo(ch, (const struct sockaddr *)&sa, sizeof(sa), 0,
                       NameInfoCallback, &ni_res);
      ClearFails();
      EXPECT_TRUE(ni_res.done_);
      if (ni_res.status_ == ARES_SUCCESS) {
        EXPECT_EQ("present.example", ni_res.node_)
          << "getnameinfo alloc #" << ii;
        ni_ok_at = ii;
      } else {
        EXPECT_EQ(ARES_ENOMEM, ni_res.status_) << "getnameinfo alloc #" << ii;
      }
    }
    if (verbose) {
      std::cerr << "getnameinfo first succeeded at alloc #" << ni_ok_at
                << std::endl;
    }
    EXPECT_GT(ni_ok_at, 1);
    EXPECT_LT(ni_ok_at, 40);

    ares_destroy(ch);
  }

  {
    ares_channel_t *ch = InitHostsChannel("fb", hostsfile.filename(), true);
    ASSERT_NE(nullptr, ch);

    AddrInfoResult warmup = {};
    ares_getaddrinfo(ch, "present.example", NULL, &hints, AddrInfoCallback,
                     &warmup);
    EXPECT_TRUE(warmup.done_);
    EXPECT_EQ(ARES_SUCCESS, warmup.status_);

    /* On a "fb" channel with no DNS servers, an OOM while converting a matched
     * hosts entry must fail with ARES_ENOMEM rather than falling through to
     * DNS ('b' -> ARES_ENOSERVER). */
    int fb_ok_at = 0;
    for (int ii = 1; ii <= 64 && fb_ok_at == 0; ii++) {
      AddrInfoResult fb_res = {};
      ClearFails();
      SetAllocFail(ii);
      ares_getaddrinfo(ch, "present.example", NULL, &hints, AddrInfoCallback,
                       &fb_res);
      ClearFails();
      EXPECT_TRUE(fb_res.done_);
      if (fb_res.status_ == ARES_SUCCESS) {
        fb_ok_at = ii;
      } else {
        EXPECT_EQ(ARES_ENOMEM, fb_res.status_)
          << "fb getaddrinfo alloc #" << ii;
      }
    }
    if (verbose) {
      std::cerr << "fb getaddrinfo first succeeded at alloc #" << fb_ok_at
                << std::endl;
    }
    EXPECT_GT(fb_ok_at, 1);
    EXPECT_LT(fb_ok_at, 40);

    /* Reverse hosts-file lookup OOM in ares_gethostbyaddr() must propagate
     * ARES_ENOMEM instead of falling through to DNS. */
    int h_ok_at = 0;
    for (int ii = 1; ii <= 64 && h_ok_at == 0; ii++) {
      HostResult h_res;
      ClearFails();
      SetAllocFail(ii);
      ares_gethostbyaddr(ch, &addr4, sizeof(addr4), AF_INET, HostCallback,
                         &h_res);
      ClearFails();
      EXPECT_TRUE(h_res.done_);
      if (h_res.status_ == ARES_SUCCESS) {
        h_ok_at = ii;
      } else {
        EXPECT_EQ(ARES_ENOMEM, h_res.status_)
          << "fb gethostbyaddr alloc #" << ii;
      }
    }
    if (verbose) {
      std::cerr << "fb gethostbyaddr first succeeded at alloc #" << h_ok_at
                << std::endl;
    }
    EXPECT_GT(h_ok_at, 1);
    EXPECT_LT(h_ok_at, 40);

    ares_destroy(ch);
  }
}

TEST_F(LibraryTest, HostsPathDirectoryFallsThrough)
{
  std::string  hostsdir_path = TempNam(nullptr, "ares");
  TransientDir hostsdir(hostsdir_path);

  ares_buf_t  *buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  ares_status_t load_status = ares_buf_load_file(hostsdir_path.c_str(), buf);
  EXPECT_NE(ARES_ENOMEM, load_status);
  ares_buf_destroy(buf);

  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_INET;

  struct in_addr addr4;
  ares_inet_pton(AF_INET, "192.0.2.1", &addr4);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr   = addr4;

  {
    ares_channel_t *ch = InitHostsChannel("fb", hostsdir_path.c_str(), true);
    ASSERT_NE(nullptr, ch);

    AddrInfoResult ai_res = {};
    ares_getaddrinfo(ch, "present.example", NULL, &hints, AddrInfoCallback,
                     &ai_res);
    EXPECT_TRUE(ai_res.done_);
    EXPECT_EQ(ARES_ENOSERVER, ai_res.status_);

    HostResult host_res;
    ares_gethostbyname(ch, "present.example", AF_INET, HostCallback, &host_res);
    EXPECT_TRUE(host_res.done_);
    EXPECT_EQ(ARES_ENOSERVER, host_res.status_);

    HostResult rev_res;
    ares_gethostbyaddr(ch, &addr4, sizeof(addr4), AF_INET, HostCallback,
                       &rev_res);
    EXPECT_TRUE(rev_res.done_);
    EXPECT_EQ(ARES_ENOTFOUND, rev_res.status_);

    ares_destroy(ch);
  }

  {
    ares_channel_t *ch = InitHostsChannel("f", hostsdir_path.c_str());
    ASSERT_NE(nullptr, ch);

    AddrInfoResult missing_res = {};
    ares_getaddrinfo(ch, "present.example", NULL, &hints, AddrInfoCallback,
                     &missing_res);
    EXPECT_TRUE(missing_res.done_);
    EXPECT_EQ(ARES_ENOTFOUND, missing_res.status_);

    AddrInfoResult lh_res = {};
    ares_getaddrinfo(ch, "localhost", NULL, &hints, AddrInfoCallback, &lh_res);
    EXPECT_TRUE(lh_res.done_);
    EXPECT_EQ(ARES_SUCCESS, lh_res.status_);

    NameInfoResult ni_res = {};
    ares_getnameinfo(ch, (const struct sockaddr *)&sa, sizeof(sa), 0,
                     NameInfoCallback, &ni_res);
    EXPECT_TRUE(ni_res.done_);
    EXPECT_EQ(ARES_SUCCESS, ni_res.status_);
    EXPECT_EQ("192.0.2.1", ni_res.node_);

    ares_destroy(ch);
  }
}

// Build a record holding one TXT RR with the strings "ab", "cd" and "ef".
static ares_dns_rr_t *TxtTestRecord(ares_dns_record_t **dnsrec)
{
  ares_dns_rr_t *rr     = nullptr;
  const char    *strs[] = { "ab", "cd", "ef" };

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(*dnsrec, "example.com", ARES_REC_TYPE_TXT,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, *dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_TXT, ARES_CLASS_IN, 3600));
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                   (const unsigned char *)strs[i], 2));
  }
  return rr;
}

static std::string TxtCombined(const ares_dns_rr_t *rr)
{
  size_t               len = 0;
  const unsigned char *val = ares_dns_rr_get_bin(rr, ARES_RR_TXT_DATA, &len);
  if (val == nullptr) {
    return "<null>";
  }
  EXPECT_EQ(0, val[len]);
  return std::string((const char *)val, len);
}

static std::string TxtMembers(const ares_dns_rr_t *rr)
{
  std::string s;
  for (size_t i = 0; i < ares_dns_rr_get_abin_cnt(rr, ARES_RR_TXT_DATA); i++) {
    size_t               len = 0;
    const unsigned char *v =
      ares_dns_rr_get_abin(rr, ARES_RR_TXT_DATA, i, &len);
    if (v == nullptr) {
      return "<null>";
    }
    s += (i ? " " : "") + std::string((const char *)v, len);
  }
  return s;
}

// Issue #1440: ares_dns_rr_get_bin() takes a const record, so reading the
// combined TXT value must not allocate or free anything.
TEST_F(LibraryTest, DNSRecordTxtCombinedGetterIsReadOnly)
{
  ares_dns_record_t   *dnsrec = nullptr;
  ares_dns_record_t   *parsed = nullptr;
  const ares_dns_rr_t *rr     = TxtTestRecord(&dnsrec);
  unsigned char       *msg    = nullptr;
  size_t               msglen = 0;

  SetAllocFail(1);
  EXPECT_EQ("abcdef", TxtCombined(rr));
  ClearFails();

  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed));
  rr = ares_dns_record_rr_get_const(parsed, ARES_SECTION_ANSWER, 0);
  SetAllocFail(1);
  EXPECT_EQ("abcdef", TxtCombined(rr));
  ClearFails();

  ares_free_string(msg);
  ares_dns_record_destroy(parsed);
  ares_dns_record_destroy(dnsrec);
}

// The combined TXT value is correct after every kind of change, and a change
// that fails for lack of memory leaves the value unchanged.
TEST_F(LibraryTest, DNSRecordTxtCombinedAfterChange)
{
  ares_dns_record_t *dnsrec = nullptr;
  ares_dns_rr_t     *rr     = TxtTestRecord(&dnsrec);

  EXPECT_EQ("abcdef", TxtCombined(rr));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_del_abin(rr, ARES_RR_TXT_DATA, 1));
  EXPECT_EQ("abef", TxtCombined(rr));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                               (const unsigned char *)"", 0));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                               (const unsigned char *)"g", 1));
  EXPECT_EQ("abefg", TxtCombined(rr));

  // Fail each allocation of an add and a delete in turn, on a fresh record
  // each time: either outcome must leave strings and combined value in sync.
  for (int ii = 1; ii <= 8; ii++) {
    for (int del = 0; del <= 1; del++) {
      static const char *done[2][2] = {
        { "ab cd ef gh", "abcdefgh" },
        { "ab ef",       "abef"     }
      };
      ares_dns_record_t *rec = nullptr;
      ares_dns_rr_t     *r   = TxtTestRecord(&rec);
      ares_status_t      status;
      SetAllocFail(ii);
      status = del ? ares_dns_rr_del_abin(r, ARES_RR_TXT_DATA, 1)
                   : ares_dns_rr_add_abin(r, ARES_RR_TXT_DATA,
                                          (const unsigned char *)"gh", 2);
      ClearFails();
      if (status == ARES_SUCCESS) {
        EXPECT_EQ(done[del][0], TxtMembers(r)) << " failed alloc #" << ii;
        EXPECT_EQ(done[del][1], TxtCombined(r)) << " failed alloc #" << ii;
      } else {
        EXPECT_EQ(ARES_ENOMEM, status) << " failed alloc #" << ii;
        EXPECT_EQ("ab cd ef", TxtMembers(r)) << " failed alloc #" << ii;
        EXPECT_EQ("abcdef", TxtCombined(r)) << " failed alloc #" << ii;
      }
      ares_dns_record_destroy(rec);
    }
  }

  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(rr, ARES_RR_TXT_DATA,
                                              (const unsigned char *)"xyz", 3));
  EXPECT_EQ("xyz", TxtCombined(rr));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_del_abin(rr, ARES_RR_TXT_DATA, 0));
  EXPECT_EQ("", TxtCombined(rr));

  ares_dns_record_destroy(dnsrec);
}

// Replacing the TXT value is transactional: a failed allocation must leave
// all existing strings and the combined value untouched.
TEST_F(LibraryTest, DNSRecordTxtSetBinAllocFail)
{
  for (int ii = 1; ii <= 16; ii++) {
    ares_dns_record_t *rec = nullptr;
    ares_dns_rr_t     *r   = TxtTestRecord(&rec);
    ares_status_t      status;

    SetAllocFail(ii);
    status =
      ares_dns_rr_set_bin(r, ARES_RR_TXT_DATA, (const unsigned char *)"xyz", 3);
    ClearFails();
    if (status == ARES_SUCCESS) {
      EXPECT_EQ("xyz", TxtMembers(r)) << " failed alloc #" << ii;
      EXPECT_EQ("xyz", TxtCombined(r)) << " failed alloc #" << ii;
    } else {
      EXPECT_EQ(ARES_ENOMEM, status) << " failed alloc #" << ii;
      EXPECT_EQ("ab cd ef", TxtMembers(r)) << " failed alloc #" << ii;
      EXPECT_EQ("abcdef", TxtCombined(r)) << " failed alloc #" << ii;
    }
    ares_dns_record_destroy(rec);
  }
}

// A parse with failing allocations either fails cleanly or produces the full
// combined value.
TEST_F(LibraryTest, DNSRecordTxtParseAllocFail)
{
  ares_dns_record_t *dnsrec = nullptr;
  unsigned char     *msg    = nullptr;
  size_t             msglen = 0;
  bool               done   = false;

  TxtTestRecord(&dnsrec);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  for (int ii = 1; ii <= 64 && !done; ii++) {
    ares_dns_record_t *parsed = nullptr;
    ares_status_t      status;

    SetAllocFail(ii);
    status = ares_dns_parse(msg, msglen, 0, &parsed);
    ClearFails();
    if (status == ARES_SUCCESS) {
      EXPECT_EQ("abcdef", TxtCombined(ares_dns_record_rr_get_const(
                            parsed, ARES_SECTION_ANSWER, 0)));
      done = true;
    } else {
      EXPECT_EQ(ARES_ENOMEM, status) << " failed alloc #" << ii;
      EXPECT_EQ(nullptr, parsed);
    }
    ares_dns_record_destroy(parsed);
  }
  EXPECT_TRUE(done);

  ares_free_string(msg);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSWriteOversizedRdlength)
{
  ares_dns_record_t         *dnsrec = nullptr;
  ares_dns_rr_t             *rr     = nullptr;
  unsigned char             *msg    = nullptr;
  size_t                     msglen = 0;

  // 300 x 255-byte character-strings = rdlength 76500 > 65535.
  std::vector<unsigned char> str(255, 'x');

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_TXT,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_TXT, ARES_CLASS_IN, 3600));
  for (size_t i = 0; i < 300; i++) {
    EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                                 str.data(), str.size()));
  }

  // rdlength does not fit in 16 bits and must not be silently truncated into
  // a structurally corrupt message reported as ARES_SUCCESS.
  EXPECT_EQ(ARES_EBADQUERY, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(nullptr, msg);
  EXPECT_EQ(0U, msglen);

#ifndef CARES_SYMBOL_HIDING
  /* The failed frame and its TCP prefix must both be rolled back, even
   * if growing the buffer reclaimed bytes before the queued data. */
  ares_buf_t *buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, "abc"));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, 1));
  EXPECT_EQ(ARES_EBADQUERY, ares_dns_write_buf_tcp(dnsrec, buf));
  size_t               len  = 0;
  const unsigned char *data = ares_buf_peek(buf, &len);
  ASSERT_EQ(2U, len);
  EXPECT_EQ(0, memcmp(data, "bc", len));
  ares_buf_destroy(buf);
#endif

  ares_dns_record_destroy(dnsrec);
  ares_free_string(msg);
}

TEST_F(LibraryTest, DNSWriteMaximumMessageSize)
{
  ares_dns_record_t *dnsrec   = nullptr;
  ares_dns_record_t *parsed   = nullptr;
  ares_dns_rr_t     *rr       = nullptr;
  unsigned char     *msg      = nullptr;
  size_t             msglen   = 0;
  size_t             overhead = 0;
  size_t             max_data = 0;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "",
                                   ARES_REC_TYPE_RAW_RR, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_RAW_RR_TYPE, 65432));

  // Measure the fixed framing with a one-byte raw record, so the exact
  // per-byte limit can be hit: the largest message that fits must write and
  // parse back, and a single extra byte must be rejected.
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(
                            rr, ARES_RR_RAW_RR_DATA,
                            reinterpret_cast<const unsigned char *>("x"), 1));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));
  overhead = msglen - 1; /* framing without the data byte */
  ares_free_string(msg);
  msg = nullptr;

  max_data = 65535 - overhead;
  std::vector<unsigned char> data(max_data, 'x');
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(rr, ARES_RR_RAW_RR_DATA,
                                              data.data(), data.size()));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(65535U, msglen);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed));
  ares_dns_record_destroy(parsed);
  parsed = nullptr;
  ares_free_string(msg);
  msg = nullptr;

  data.push_back('x');
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(rr, ARES_RR_RAW_RR_DATA,
                                              data.data(), data.size()));
  EXPECT_EQ(ARES_EBADQUERY, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(nullptr, msg);
  EXPECT_EQ(0U, msglen);

  ares_dns_record_destroy(dnsrec);
  ares_free_string(msg);
}

TEST_F(LibraryTest, DNSRecordBinGettersClearLengthOnError)
{
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;
  size_t             len;

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR | ARES_FLAG_RD,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER,
                                   "example.com", ARES_REC_TYPE_A,
                                   ARES_CLASS_IN, 300));

  len = 99;
  EXPECT_EQ(nullptr, ares_dns_rr_get_bin(rr, ARES_RR_DS_DIGEST, &len));
  EXPECT_EQ((size_t)0, len);

  len = 99;
  EXPECT_EQ(nullptr, ares_dns_rr_get_bin(rr, ARES_RR_TXT_DATA, &len));
  EXPECT_EQ((size_t)0, len);

  len = 99;
  EXPECT_EQ(nullptr, ares_dns_rr_get_abin(rr, ARES_RR_TXT_DATA, 0, &len));
  EXPECT_EQ((size_t)0, len);

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSRecordRrAddAnyRejected)
{
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR | ARES_FLAG_RD,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  /* ANY is a query-only match type, not a response resource record. */
  EXPECT_EQ(ARES_EFORMERR, ares_dns_record_rr_add(
                             &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                             ARES_REC_TYPE_ANY, ARES_CLASS_IN, 300));
  EXPECT_EQ(nullptr, rr);
  EXPECT_EQ((size_t)0, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));

  /* It remains valid for the question section. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_ANY,
                                      ARES_CLASS_IN));

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSRecordInvalidArgsClearOutputs)
{
  ares_dns_record_t *dnsrec = NULL;
  const char        *name   = "stale";
  ares_dns_rec_type_t qtype = ARES_REC_TYPE_A;
  ares_dns_class_t    qclass = ARES_CLASS_IN;
  ares_dns_rr_t      *rr;

  EXPECT_EQ(ARES_EFORMERR,
            ares_dns_record_query_get(NULL, 0, &name, &qtype, &qclass));
  EXPECT_EQ(nullptr, name);
  EXPECT_EQ(0, (int)qtype);
  EXPECT_EQ(0, (int)qclass);

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR | ARES_FLAG_RD,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  name   = "stale";
  qtype  = ARES_REC_TYPE_A;
  qclass = ARES_CLASS_IN;
  EXPECT_EQ(ARES_EFORMERR,
            ares_dns_record_query_get(dnsrec, 0, &name, &qtype, &qclass));
  EXPECT_EQ(nullptr, name);
  EXPECT_EQ(0, (int)qtype);
  EXPECT_EQ(0, (int)qclass);

  /* ANY is rejected for a resource record, but the output must be cleared. */
  rr = reinterpret_cast<ares_dns_rr_t *>(0x1);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_ANY, ARES_CLASS_IN, 300));
  EXPECT_EQ(nullptr, rr);

  rr = reinterpret_cast<ares_dns_rr_t *>(0x1);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, nullptr,
                            ARES_REC_TYPE_A, ARES_CLASS_IN, 300));
  EXPECT_EQ(nullptr, rr);

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSRecordDelOptNotFound)
{
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR | ARES_FLAG_RD,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));

  EXPECT_EQ(ARES_ENOTFOUND, ares_dns_rr_del_opt_byid(rr, ARES_RR_OPT_OPTIONS,
                                                     ARES_OPT_PARAM_NSID));

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSRecord) {
  ares_dns_record_t   *dnsrec = NULL;
  ares_dns_rr_t       *rr     = NULL;
  struct in_addr       addr;
  struct ares_in6_addr addr6;
  unsigned char       *msg    = NULL;
  size_t               msglen = 0;
  size_t               qdcount = 0;
  size_t               ancount = 0;
  size_t               nscount = 0;
  size_t               arcount = 0;

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_create(&dnsrec, 0x1234,
      ARES_FLAG_QR|ARES_FLAG_AA|ARES_FLAG_RD|ARES_FLAG_RA,
      ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  /* == Question == */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_query_add(dnsrec, "example.com",
      ARES_REC_TYPE_ANY,
      ARES_CLASS_IN));

  /* == Answer == */
  /* A */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_A, ARES_CLASS_IN, 600));

  EXPECT_EQ(600, ares_dns_rr_get_ttl(rr));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_ttl(rr, 300));
  EXPECT_EQ(300, ares_dns_rr_get_ttl(rr));

  EXPECT_LT(0, ares_inet_pton(AF_INET, "1.1.1.1", &addr));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));
  /* AAAA */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_AAAA, ARES_CLASS_IN, 300));
  EXPECT_LT(0, ares_inet_pton(AF_INET6, "2600::4", &addr6));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_addr6(rr, ARES_RR_AAAA_ADDR, &addr6));
  /* MX */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_MX, ARES_CLASS_IN, 3600));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_MX_PREFERENCE, 10));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_MX_EXCHANGE, "mail.example.com"));
  /* CNAME */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_CNAME, ARES_CLASS_IN, 3600));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_CNAME_CNAME, "b.example.com"));
  /* TXT */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_TXT, ARES_CLASS_IN, 3600));
  const char txt1[] = "blah=here blah=there anywhere";
  const char txt2[] = "some other record";
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA, (unsigned char *)txt1,
      sizeof(txt1)-1));
   EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA, (unsigned char *)txt2,
      sizeof(txt2)-1));
  /* SIG */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_SIG, ARES_CLASS_ANY, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_SIG_TYPE_COVERED, ARES_REC_TYPE_TXT));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_SIG_ALGORITHM, 1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_SIG_LABELS, 1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SIG_ORIGINAL_TTL, 3200));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SIG_EXPIRATION, (unsigned int)time(NULL)));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SIG_INCEPTION, (unsigned int)time(NULL) - (86400 * 365)));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_SIG_KEY_TAG, 0x1234));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_SIG_SIGNERS_NAME, "signer.example.com"));
  const unsigned char sig[] = {
    0xd2, 0xab, 0xde, 0x24, 0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5,
    0x4d, 0xf0, 0x34, 0xb9, 0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e,
    0x45, 0x61, 0xcb, 0x10, 0x66, 0x18, 0xe9, 0x71 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_SIG_SIGNATURE, sig, sizeof(sig)));


  /* == Authority == */
  /* NS */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_AUTHORITY, "example.com",
      ARES_REC_TYPE_NS, ARES_CLASS_IN, 38400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "ns1.example.com"));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_AUTHORITY, "example.com",
      ARES_REC_TYPE_NS, ARES_CLASS_IN, 38400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "ns2.example.com"));
  /* SOA */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_AUTHORITY, "example.com",
      ARES_REC_TYPE_SOA, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_SOA_MNAME, "ns1.example.com"));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_SOA_RNAME, "tech\\.support.example.com"));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SOA_SERIAL, 2023110701));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SOA_REFRESH, 28800));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SOA_RETRY, 7200));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SOA_EXPIRE, 604800));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_SOA_MINIMUM, 86400));

  /* == Additional */
  /* OPT */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
      ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_OPT_UDP_SIZE, 1280));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_OPT_VERSION, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_OPT_FLAGS, 0));
  unsigned char optval[] = { 'c', '-', 'a', 'r', 'e', 's' };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS, 3 /* NSID */, optval, sizeof(optval)));
  /* PTR -- doesn't make sense, but ok */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "example.com",
      ARES_REC_TYPE_PTR, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_PTR_DNAME, "b.example.com"));
  /* HINFO */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "example.com",
      ARES_REC_TYPE_HINFO, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_HINFO_CPU, "Virtual"));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_HINFO_OS, "Linux"));
  /* SRV */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "_ldap.example.com", ARES_REC_TYPE_SRV, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_SRV_PRIORITY, 100));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_SRV_WEIGHT, 1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_SRV_PORT, 389));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_SRV_TARGET, "ldap.example.com"));
  /* TLSA */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "_443._tcp.example.com", ARES_REC_TYPE_TLSA, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_TLSA_CERT_USAGE, ARES_TLSA_USAGE_CA));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_TLSA_SELECTOR, ARES_TLSA_SELECTOR_FULL));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_TLSA_MATCH, ARES_TLSA_MATCH_SHA256));
  const unsigned char tlsa[] = {
    0xd2, 0xab, 0xde, 0x24, 0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5,
    0x4d, 0xf0, 0x34, 0xb9, 0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e,
    0x45, 0x61, 0xcb, 0x10, 0x66, 0x18, 0xe9, 0x71 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_TLSA_DATA, tlsa, sizeof(tlsa)));
  /* DS */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_DS, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_DS_KEY_TAG, 0x1234));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_DS_ALGORITHM,
      ARES_DNSSEC_ALGORITHM_RSASHA256));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_DS_DIGEST_TYPE, ARES_DS_DIGEST_SHA256));
  const unsigned char ds_digest[] = {
    0xd2, 0xab, 0xde, 0x24, 0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5,
    0x4d, 0xf0, 0x34, 0xb9, 0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e,
    0x45, 0x61, 0xcb, 0x10, 0x66, 0x18, 0xe9, 0x71 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_DS_DIGEST, ds_digest, sizeof(ds_digest)));
  /* SSHFP */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_SSHFP, ARES_CLASS_IN, 3600));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_SSHFP_ALGORITHM,
      ARES_SSHFP_ALGORITHM_RSA));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_SSHFP_FP_TYPE, ARES_SSHFP_FP_SHA256));
  const unsigned char sshfp_fp[] = {
    0xd2, 0xab, 0xde, 0x24, 0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5,
    0x4d, 0xf0, 0x34, 0xb9, 0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e,
    0x45, 0x61, 0xcb, 0x10, 0x66, 0x18, 0xe9, 0x71 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_SSHFP_FINGERPRINT, sshfp_fp,
      sizeof(sshfp_fp)));
  /* RRSIG */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_RRSIG, ARES_CLASS_ANY, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_RRSIG_TYPE_COVERED, ARES_REC_TYPE_A));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_RRSIG_ALGORITHM,
      ARES_DNSSEC_ALGORITHM_RSASHA256));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_RRSIG_LABELS, 2));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_RRSIG_ORIGINAL_TTL, 3600));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_RRSIG_EXPIRATION,
      (unsigned int)time(NULL)));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u32(rr, ARES_RR_RRSIG_INCEPTION,
      (unsigned int)time(NULL) - (86400 * 365)));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_RRSIG_KEY_TAG, 0x5678));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_RRSIG_SIGNERS_NAME, "example.com"));
  const unsigned char rrsig_sig[] = {
    0xd2, 0xab, 0xde, 0x24, 0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5,
    0x4d, 0xf0, 0x34, 0xb9, 0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e,
    0x45, 0x61, 0xcb, 0x10, 0x66, 0x18, 0xe9, 0x71 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_RRSIG_SIGNATURE, rrsig_sig,
      sizeof(rrsig_sig)));
  /* NSEC */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_NSEC, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NSEC_NEXT_DOMAIN, "next.example.com"));
  const unsigned char nsec_bitmap[] = { 0x00, 0x06, 0x40, 0x01, 0x00,
                                        0x00, 0x00, 0x03 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_NSEC_TYPE_BIT_MAPS, nsec_bitmap,
      sizeof(nsec_bitmap)));
  /* DNSKEY */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_DNSKEY, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_DNSKEY_FLAGS, 257));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_DNSKEY_PROTOCOL, 3));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_DNSKEY_ALGORITHM,
      ARES_DNSSEC_ALGORITHM_RSASHA256));
  const unsigned char dnskey_pk[] = {
    0xd2, 0xab, 0xde, 0x24, 0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5,
    0x4d, 0xf0, 0x34, 0xb9, 0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e,
    0x45, 0x61, 0xcb, 0x10, 0x66, 0x18, 0xe9, 0x71 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_DNSKEY_PUBLIC_KEY, dnskey_pk,
      sizeof(dnskey_pk)));
  /* NSEC3 */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "abc123.example.com", ARES_REC_TYPE_NSEC3, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_NSEC3_HASH_ALGORITHM,
      ARES_NSEC3_HASH_SHA1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_NSEC3_FLAGS, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_NSEC3_ITERATIONS, 10));
  const unsigned char nsec3_salt[] = { 0xaa, 0xbb, 0xcc, 0xdd };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_NSEC3_SALT, nsec3_salt,
      sizeof(nsec3_salt)));
  const unsigned char nsec3_next[] = {
    0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5, 0x4d, 0xf0, 0x34, 0xb9,
    0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_NSEC3_NEXT_HASHED_OWNER, nsec3_next,
      sizeof(nsec3_next)));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_NSEC3_TYPE_BIT_MAPS, nsec_bitmap,
      sizeof(nsec_bitmap)));
  /* NSEC3PARAM */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_NSEC3PARAM, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_NSEC3PARAM_HASH_ALGORITHM,
      ARES_NSEC3_HASH_SHA1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_NSEC3PARAM_FLAGS, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_NSEC3PARAM_ITERATIONS, 10));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_NSEC3PARAM_SALT, nsec3_salt,
      sizeof(nsec3_salt)));
  /* SVCB */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "_1234._bar.example.com", ARES_REC_TYPE_SVCB, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_SVCB_PRIORITY, 1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_SVCB_TARGET, "svc1.example.net"));
  /* IPV6 hint is a list of IPV6 addresses in network byte order, concatenated */
  struct ares_addr svcb_addr;
  svcb_addr.family = AF_UNSPEC;
  size_t               svcb_ipv6hint_len = 0;
  const unsigned char *svcb_ipv6hint = (const unsigned char *)ares_dns_pton("2001:db8::1", &svcb_addr, &svcb_ipv6hint_len);
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_opt(rr, ARES_RR_SVCB_PARAMS, ARES_SVCB_PARAM_IPV6HINT,
      svcb_ipv6hint, svcb_ipv6hint_len));
  /* Port is 16bit big endian format */
  unsigned short svcb_port = htons(1234);
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_opt(rr, ARES_RR_SVCB_PARAMS, ARES_SVCB_PARAM_PORT,
      (const unsigned char *)&svcb_port, sizeof(svcb_port)));
  /* HTTPS */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_HTTPS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_HTTPS_PRIORITY, 1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_HTTPS_TARGET, ""));

  /* In DNS string format which is 1 octet length indicator followed by string */
  const unsigned char https_alpn[] = { 0x02, 'h', '3' };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_opt(rr, ARES_RR_HTTPS_PARAMS, ARES_SVCB_PARAM_ALPN,
      https_alpn, sizeof(https_alpn)));
  /* URI */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "_ftp._tcp.example.com", ARES_REC_TYPE_URI, ARES_CLASS_IN, 3600));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_URI_PRIORITY, 10));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_URI_WEIGHT, 1));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_URI_TARGET, "ftp://ftp.example.com/public"));
  /* CAA */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_CAA, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_CAA_CRITICAL, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_CAA_TAG, "issue"));
  unsigned char caa[] = "letsencrypt.org";
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_CAA_VALUE, caa, sizeof(caa)));
  /* NAPTR */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
      "example.com", ARES_REC_TYPE_NAPTR, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_NAPTR_ORDER, 100));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_NAPTR_PREFERENCE, 10));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NAPTR_FLAGS, "S"));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NAPTR_SERVICES, "SIP+D2U"));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NAPTR_REGEXP,
      "!^.*$!sip:customer-service@example.com!"));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NAPTR_REPLACEMENT,
      "_sip._udp.example.com."));
  /* RAW_RR */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
      ARES_REC_TYPE_RAW_RR, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_RAW_RR_TYPE, 65432));
  unsigned char data[] = { 0x00 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_RAW_RR_DATA, data, sizeof(data)));

  qdcount = ares_dns_record_query_cnt(dnsrec);
  ancount = ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER);
  nscount = ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_AUTHORITY);
  arcount = ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ADDITIONAL);

  /* Write */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  ares_buf_t *hexdump = ares_buf_create();
  EXPECT_EQ(ARES_SUCCESS, ares_buf_hexdump(hexdump, msg, msglen));
  char *hexdata = ares_buf_finish_str(hexdump, NULL);
  //printf("HEXDUMP\n%s", hexdata);
  ares_free(hexdata);

  ares_dns_record_destroy(dnsrec); dnsrec = NULL;

  /* Parse */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &dnsrec));
  ares_free_string(msg); msg = NULL;

  /* Re-write */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  EXPECT_EQ(qdcount, ares_dns_record_query_cnt(dnsrec));
  EXPECT_EQ(ancount, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));
  EXPECT_EQ(nscount, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_AUTHORITY));
  EXPECT_EQ(arcount, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ADDITIONAL));

  /* Verify record fields survived roundtrip */
  /* DS - index 5 */
  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 5);
  EXPECT_EQ(ARES_REC_TYPE_DS, ares_dns_rr_get_type(rr));
  EXPECT_EQ(0x1234, ares_dns_rr_get_u16(rr, ARES_RR_DS_KEY_TAG));
  EXPECT_EQ(ARES_DNSSEC_ALGORITHM_RSASHA256,
    ares_dns_rr_get_u8(rr, ARES_RR_DS_ALGORITHM));
  EXPECT_EQ(ARES_DS_DIGEST_SHA256,
    ares_dns_rr_get_u8(rr, ARES_RR_DS_DIGEST_TYPE));
  {
    size_t len = 0;
    const unsigned char *bin = ares_dns_rr_get_bin(rr, ARES_RR_DS_DIGEST, &len);
    EXPECT_EQ(32, len);
    EXPECT_NE(nullptr, bin);
    EXPECT_EQ(0xd2, bin[0]);
  }

  /* SSHFP - index 6 */
  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 6);
  EXPECT_EQ(ARES_REC_TYPE_SSHFP, ares_dns_rr_get_type(rr));
  EXPECT_EQ(ARES_SSHFP_ALGORITHM_RSA,
    ares_dns_rr_get_u8(rr, ARES_RR_SSHFP_ALGORITHM));
  EXPECT_EQ(ARES_SSHFP_FP_SHA256,
    ares_dns_rr_get_u8(rr, ARES_RR_SSHFP_FP_TYPE));
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_SSHFP_FINGERPRINT, &len);
    EXPECT_EQ(32, len);
    EXPECT_NE(nullptr, bin);
    EXPECT_EQ(0xd2, bin[0]);
  }

  /* RRSIG - index 7 */
  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 7);
  EXPECT_EQ(ARES_REC_TYPE_RRSIG, ares_dns_rr_get_type(rr));
  EXPECT_EQ(ARES_REC_TYPE_A,
    ares_dns_rr_get_u16(rr, ARES_RR_RRSIG_TYPE_COVERED));
  EXPECT_EQ(ARES_DNSSEC_ALGORITHM_RSASHA256,
    ares_dns_rr_get_u8(rr, ARES_RR_RRSIG_ALGORITHM));
  EXPECT_EQ(2, ares_dns_rr_get_u8(rr, ARES_RR_RRSIG_LABELS));
  EXPECT_EQ(3600, ares_dns_rr_get_u32(rr, ARES_RR_RRSIG_ORIGINAL_TTL));
  EXPECT_EQ(0x5678, ares_dns_rr_get_u16(rr, ARES_RR_RRSIG_KEY_TAG));
  EXPECT_STREQ("example.com",
    ares_dns_rr_get_str(rr, ARES_RR_RRSIG_SIGNERS_NAME));
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_RRSIG_SIGNATURE, &len);
    EXPECT_EQ(32, len);
    EXPECT_NE(nullptr, bin);
  }

  /* NSEC - index 8 */
  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 8);
  EXPECT_EQ(ARES_REC_TYPE_NSEC, ares_dns_rr_get_type(rr));
  EXPECT_STREQ("next.example.com",
    ares_dns_rr_get_str(rr, ARES_RR_NSEC_NEXT_DOMAIN));
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_NSEC_TYPE_BIT_MAPS, &len);
    EXPECT_EQ(8, len);
    EXPECT_NE(nullptr, bin);
  }

  /* DNSKEY - index 9 */
  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 9);
  EXPECT_EQ(ARES_REC_TYPE_DNSKEY, ares_dns_rr_get_type(rr));
  EXPECT_EQ(257, ares_dns_rr_get_u16(rr, ARES_RR_DNSKEY_FLAGS));
  EXPECT_EQ(3, ares_dns_rr_get_u8(rr, ARES_RR_DNSKEY_PROTOCOL));
  EXPECT_EQ(ARES_DNSSEC_ALGORITHM_RSASHA256,
    ares_dns_rr_get_u8(rr, ARES_RR_DNSKEY_ALGORITHM));
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_DNSKEY_PUBLIC_KEY, &len);
    EXPECT_EQ(32, len);
    EXPECT_NE(nullptr, bin);
  }

  /* NSEC3 - index 10 */
  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 10);
  EXPECT_EQ(ARES_REC_TYPE_NSEC3, ares_dns_rr_get_type(rr));
  EXPECT_EQ(ARES_NSEC3_HASH_SHA1,
    ares_dns_rr_get_u8(rr, ARES_RR_NSEC3_HASH_ALGORITHM));
  EXPECT_EQ(0, ares_dns_rr_get_u8(rr, ARES_RR_NSEC3_FLAGS));
  EXPECT_EQ(10, ares_dns_rr_get_u16(rr, ARES_RR_NSEC3_ITERATIONS));
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_SALT, &len);
    EXPECT_EQ(4, len);
    EXPECT_NE(nullptr, bin);
    EXPECT_EQ(0xaa, bin[0]);
  }
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_NEXT_HASHED_OWNER, &len);
    EXPECT_EQ(20, len);
    EXPECT_NE(nullptr, bin);
    EXPECT_EQ(0x0d, bin[0]);
  }
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_TYPE_BIT_MAPS, &len);
    EXPECT_EQ(8, len);
    EXPECT_NE(nullptr, bin);
  }

  /* NSEC3PARAM - index 11 */
  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 11);
  EXPECT_EQ(ARES_REC_TYPE_NSEC3PARAM, ares_dns_rr_get_type(rr));
  EXPECT_EQ(ARES_NSEC3_HASH_SHA1,
    ares_dns_rr_get_u8(rr, ARES_RR_NSEC3PARAM_HASH_ALGORITHM));
  EXPECT_EQ(0, ares_dns_rr_get_u8(rr, ARES_RR_NSEC3PARAM_FLAGS));
  EXPECT_EQ(10, ares_dns_rr_get_u16(rr, ARES_RR_NSEC3PARAM_ITERATIONS));
  {
    size_t len = 0;
    const unsigned char *bin =
      ares_dns_rr_get_bin(rr, ARES_RR_NSEC3PARAM_SALT, &len);
    EXPECT_EQ(4, len);
    EXPECT_NE(nullptr, bin);
    EXPECT_EQ(0xaa, bin[0]);
  }

  /* Iterate and print */
  ares_buf_t *printmsg = ares_buf_create();
  ares_buf_append_str(printmsg, ";; ->>HEADER<<- opcode: ");
  ares_buf_append_str(printmsg, ares_dns_opcode_tostr(ares_dns_record_get_opcode(dnsrec)));
  ares_buf_append_str(printmsg, ", status: ");
  ares_buf_append_str(printmsg, ares_dns_rcode_tostr(ares_dns_record_get_rcode(dnsrec)));
  ares_buf_append_str(printmsg, ", id: ");
  ares_buf_append_num_dec(printmsg, (size_t)ares_dns_record_get_id(dnsrec), 0);
  ares_buf_append_str(printmsg, "\n;; flags: ");
  ares_buf_append_num_hex(printmsg, (size_t)ares_dns_record_get_flags(dnsrec), 0);
  ares_buf_append_str(printmsg, "; QUERY: ");
  ares_buf_append_num_dec(printmsg, ares_dns_record_query_cnt(dnsrec), 0);
  ares_buf_append_str(printmsg, ", ANSWER: ");
  ares_buf_append_num_dec(printmsg, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER), 0);
  ares_buf_append_str(printmsg, ", AUTHORITY: ");
  ares_buf_append_num_dec(printmsg, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_AUTHORITY), 0);
  ares_buf_append_str(printmsg, ", ADDITIONAL: ");
  ares_buf_append_num_dec(printmsg, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ADDITIONAL), 0);
  ares_buf_append_str(printmsg, "\n\n");
  ares_buf_append_str(printmsg, ";; QUESTION SECTION:\n");
  for (size_t i = 0; i < ares_dns_record_query_cnt(dnsrec); i++) {
    const char         *name;
    ares_dns_rec_type_t qtype;
    ares_dns_class_t    qclass;
    ares_dns_record_query_get(dnsrec, i, &name, &qtype, &qclass);
    ares_buf_append_str(printmsg, ";");
    ares_buf_append_str(printmsg, name);
    ares_buf_append_str(printmsg, ".\t\t\t");
    ares_buf_append_str(printmsg, ares_dns_class_tostr(qclass));
    ares_buf_append_str(printmsg, "\t");
    ares_buf_append_str(printmsg, ares_dns_rec_type_tostr(qtype));
    ares_buf_append_str(printmsg, "\n");
  }
  ares_buf_append_str(printmsg, "\n");
  for (size_t i = ARES_SECTION_ANSWER; i < ARES_SECTION_ADDITIONAL + 1; i++) {
    ares_buf_append_str(printmsg, ";; ");
    ares_buf_append_str(printmsg, ares_dns_section_tostr((ares_dns_section_t)i));
    ares_buf_append_str(printmsg, " SECTION:\n");
    for (size_t j = 0; j < ares_dns_record_rr_cnt(dnsrec, (ares_dns_section_t)i); j++) {
      rr = ares_dns_record_rr_get(dnsrec, (ares_dns_section_t)i, j);
      ares_buf_append_str(printmsg, ares_dns_rr_get_name(rr));
      ares_buf_append_str(printmsg, ".\t\t\t");
      ares_buf_append_str(printmsg, ares_dns_class_tostr(ares_dns_rr_get_class(rr)));
      ares_buf_append_str(printmsg, "\t");
      ares_buf_append_str(printmsg, ares_dns_rec_type_tostr(ares_dns_rr_get_type(rr)));
      ares_buf_append_str(printmsg, "\t");
      ares_buf_append_num_dec(printmsg, ares_dns_rr_get_ttl(rr), 0);
      ares_buf_append_str(printmsg, "\t");

      size_t keys_cnt;
      const ares_dns_rr_key_t *keys = ares_dns_rr_get_keys(ares_dns_rr_get_type(rr), &keys_cnt);
      for (size_t k = 0; k<keys_cnt; k++) {
        char buf[256] = "";
        ares_buf_append_str(printmsg, ares_dns_rr_key_tostr(keys[k]));
        ares_buf_append_str(printmsg, "=");
        switch (ares_dns_rr_key_datatype(keys[k])) {
          case ARES_DATATYPE_INADDR:
            ares_inet_ntop(AF_INET, ares_dns_rr_get_addr(rr, keys[k]), buf, sizeof(buf));
            ares_buf_append_str(printmsg, buf);
            break;
          case ARES_DATATYPE_INADDR6:
            ares_inet_ntop(AF_INET6, ares_dns_rr_get_addr6(rr, keys[k]), buf, sizeof(buf));
            ares_buf_append_str(printmsg, buf);
            break;
          case ARES_DATATYPE_U8:
            ares_buf_append_num_dec(printmsg, ares_dns_rr_get_u8(rr, keys[k]), 0);
            break;
          case ARES_DATATYPE_U16:
            ares_buf_append_num_dec(printmsg, ares_dns_rr_get_u16(rr, keys[k]), 0);
            break;
          case ARES_DATATYPE_U32:
            ares_buf_append_num_dec(printmsg, ares_dns_rr_get_u32(rr, keys[k]), 0);
            break;
          case ARES_DATATYPE_NAME:
          case ARES_DATATYPE_STR:
            ares_buf_append_byte(printmsg, '"');
            ares_buf_append_str(printmsg, ares_dns_rr_get_str(rr, keys[k]));
            ares_buf_append_byte(printmsg, '"');
            break;
          case ARES_DATATYPE_BIN:
            /* TODO */
            break;
          case ARES_DATATYPE_BINP:
            {
              ares_buf_append_byte(printmsg, '"');
              size_t templen;
              ares_buf_append_str(printmsg, (const char *)ares_dns_rr_get_bin(rr, keys[k], &templen));
              ares_buf_append_byte(printmsg, '"');
            }
            break;
          case ARES_DATATYPE_ABINP:
            for (size_t a=0; a<ares_dns_rr_get_abin_cnt(rr, keys[k]); a++) {
              if (a != 0) {
                ares_buf_append_byte(printmsg, ' ');
              }
              ares_buf_append_byte(printmsg, '"');
              size_t templen;
              ares_buf_append_str(printmsg, (const char *)ares_dns_rr_get_abin(rr, keys[k], a, &templen));
              ares_buf_append_byte(printmsg, '"');
            }
            break;
          case ARES_DATATYPE_OPT:
            /* TODO */
            break;
        }
        ares_buf_append_str(printmsg, " ");
      }
      ares_buf_append_str(printmsg, "\n");
    }
  }
  ares_buf_append_str(printmsg, ";; SIZE: ");
  ares_buf_append_num_dec(printmsg, msglen, 0);
  ares_buf_append_str(printmsg, "\n\n");

  char *printdata = ares_buf_finish_str(printmsg, NULL);
  //printf("%s", printdata);
  ares_free(printdata);

  ares_dns_record_destroy(dnsrec);
  ares_free_string(msg);

  // Invalid
  EXPECT_NE(ARES_SUCCESS, ares_dns_parse(NULL, 0, 0, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_dns_record_create(NULL, 0, 0, ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(0, ares_dns_record_get_id(NULL));
  EXPECT_EQ(0, ares_dns_record_get_flags(NULL));
  EXPECT_EQ(0, (int)ares_dns_record_get_opcode(NULL));
  EXPECT_EQ(0, (int)ares_dns_record_get_rcode(NULL));
  EXPECT_EQ(0, (int)ares_dns_record_query_cnt(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_dns_record_query_set_name(NULL, 0, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_dns_record_query_set_type(NULL, 0, ARES_REC_TYPE_A));
  EXPECT_NE(ARES_SUCCESS, ares_dns_record_query_get(NULL, 0, NULL, NULL, NULL));
  EXPECT_EQ(0, ares_dns_record_rr_cnt(NULL, ARES_SECTION_ANSWER));
  EXPECT_NE(ARES_SUCCESS, ares_dns_record_rr_add(NULL, NULL, ARES_SECTION_ANSWER, NULL, ARES_REC_TYPE_A, ARES_CLASS_IN, 0));
  EXPECT_NE(ARES_SUCCESS, ares_dns_record_rr_del(NULL, ARES_SECTION_ANSWER, 0));
  EXPECT_EQ(nullptr, ares_dns_record_rr_get(NULL, ARES_SECTION_ANSWER, 0));
  EXPECT_EQ(nullptr, ares_dns_rr_get_name(NULL));
  EXPECT_EQ(0, (int)ares_dns_rr_get_type(NULL));
  EXPECT_EQ(0, (int)ares_dns_rr_get_class(NULL));
  EXPECT_EQ(0, ares_dns_rr_get_ttl(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_dns_rr_set_ttl(NULL, 100));
  EXPECT_NE(ARES_SUCCESS, ares_dns_write(NULL, NULL, NULL));
#ifndef CARES_SYMBOL_HIDING
  ares_dns_record_ttl_decrement(NULL, 0);
#endif
  EXPECT_EQ(nullptr, ares_dns_rr_get_addr(NULL, ARES_RR_A_ADDR));
  EXPECT_EQ(nullptr, ares_dns_rr_get_addr(NULL, ARES_RR_NS_NSDNAME));
  EXPECT_EQ(nullptr, ares_dns_rr_get_addr6(NULL, ARES_RR_AAAA_ADDR));
  EXPECT_EQ(nullptr, ares_dns_rr_get_addr6(NULL, ARES_RR_NS_NSDNAME));
  EXPECT_EQ(0, ares_dns_rr_get_u8(NULL, ARES_RR_SIG_ALGORITHM));
  EXPECT_EQ(0, ares_dns_rr_get_u8(NULL, ARES_RR_NS_NSDNAME));
  EXPECT_EQ(0, ares_dns_rr_get_u16(NULL, ARES_RR_MX_PREFERENCE));
  EXPECT_EQ(0, ares_dns_rr_get_u16(NULL, ARES_RR_NS_NSDNAME));
  EXPECT_EQ(0, ares_dns_rr_get_u32(NULL, ARES_RR_SOA_SERIAL));
  EXPECT_EQ(0, ares_dns_rr_get_u32(NULL, ARES_RR_NS_NSDNAME));
  EXPECT_EQ(nullptr, ares_dns_rr_get_bin(NULL, ARES_RR_TXT_DATA, NULL));
  EXPECT_EQ(nullptr, ares_dns_rr_get_bin(NULL, ARES_RR_NS_NSDNAME, NULL));
  EXPECT_EQ(nullptr, ares_dns_rr_get_str(NULL, ARES_RR_NS_NSDNAME));
  EXPECT_EQ(nullptr, ares_dns_rr_get_str(NULL, ARES_RR_MX_PREFERENCE));
  EXPECT_EQ(0, ares_dns_rr_get_opt_cnt(NULL, ARES_RR_OPT_OPTIONS));
  EXPECT_EQ(0, ares_dns_rr_get_opt_cnt(NULL, ARES_RR_A_ADDR));
  EXPECT_EQ(65535, ares_dns_rr_get_opt(NULL, ARES_RR_OPT_OPTIONS, 0, NULL, NULL));
  EXPECT_EQ(65535, ares_dns_rr_get_opt(NULL, ARES_RR_A_ADDR, 0, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_dns_rr_get_opt_byid(NULL, ARES_RR_OPT_OPTIONS, 1, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_dns_rr_get_opt_byid(NULL, ARES_RR_A_ADDR, 1, NULL, NULL));
}

TEST_F(LibraryTest, DNSNameCompression14Bit) {
  ares_dns_record_t          *dnsrec = NULL;
  ares_dns_rr_t              *rr     = NULL;
  unsigned char              *msg    = NULL;
  size_t                      msglen = 0;
  std::vector<unsigned char>  txt(255, 'a');

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
      ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_ANY,
      ARES_CLASS_IN));

  /* Pad the message well past the 14-bit (16383 byte) compression pointer
   * limit with large TXT records. */
  for (size_t i = 0; i < 80; i++) {
    EXPECT_EQ(ARES_SUCCESS,
      ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
        ARES_REC_TYPE_TXT, ARES_CLASS_IN, 0));
    EXPECT_EQ(ARES_SUCCESS,
      ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA, txt.data(), txt.size()));
  }

  /* Past byte 16383, add a repeated owner name.  Its first occurrence lands at
   * an offset that doesn't fit in 14 bits, so it must not be recorded as a
   * compression target; the second occurrence must not be emitted as a pointer
   * to (offset & 0x3FFF), which would corrupt the message.  It instead
   * compresses only against the in-range example.com target. */
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(ARES_SUCCESS,
      ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER,
        "repeat.example.com", ARES_REC_TYPE_TXT, ARES_CLASS_IN, 0));
    EXPECT_EQ(ARES_SUCCESS,
      ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA, txt.data(), txt.size()));
  }

  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_GT(msglen, 0x3FFFU);

  /* 12 hdr + 17 question + 80*268 compressed TXT + 2*275 repeat TXT.
   * An exact size also verifies compression remains active for names
   * below the limit. */
  EXPECT_EQ(22019U, msglen);

  /* Before the fix this parse failed / mis-parsed on the truncated pointer. */
  ares_dns_record_t *parsed = NULL;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed));
  ASSERT_NE(nullptr, parsed);

  size_t ancount = ares_dns_record_rr_cnt(parsed, ARES_SECTION_ANSWER);
  EXPECT_EQ(82U, ancount);
  const ares_dns_rr_t *last =
    ares_dns_record_rr_get_const(parsed, ARES_SECTION_ANSWER, ancount - 1);
  ASSERT_NE(nullptr, last);
  EXPECT_STREQ("repeat.example.com", ares_dns_rr_get_name(last));

  ares_dns_record_destroy(parsed);
  ares_free_string(msg);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSNameWriteEscapedPresentation) {
  /* A name is at most 255 octets on the wire, but its presentation form
   * escapes each non-printable octet as "\DDD" (4 chars).  A 3x63 octet name
   * of 0xFF (192 wire octets, well under the 255 limit) therefore has a 758
   * character presentation form, which did not fit the writer's fixed name
   * buffer and made ares_dns_write() reject this valid name with
   * ARES_EBADNAME.  It must round-trip. */
  std::string label;
  for (size_t i = 0; i < 63; i++) {
    label += "\\255";
  }
  std::string name = label + "." + label + "." + label;
  EXPECT_EQ(758U, name.size());

  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
      ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_NS,
      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_NS, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, name.c_str()));

  unsigned char *msg    = NULL;
  size_t         msglen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  ares_dns_record_t *parsed = NULL;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed));
  ASSERT_NE(nullptr, parsed);
  const ares_dns_rr_t *nrr =
    ares_dns_record_rr_get_const(parsed, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, nrr);
  EXPECT_STREQ(name.c_str(), ares_dns_rr_get_str(nrr, ARES_RR_NS_NSDNAME));

  ares_dns_record_destroy(parsed);
  ares_free_string(msg);

  /* A name longer than any valid escaped presentation form is rejected rather
   * than truncated into a different name. */
  std::string toolong(1100, 'a');
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, toolong.c_str()));
  msg    = NULL;
  msglen = 0;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(nullptr, msg);

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSWriteRootNameNotCompressed)
{
  /* A bare root name must always be written as the single zero octet, never
   * as a 2-octet compression pointer to an earlier root label (RFC 1035
   * 4.1.4).  The pointer form is legal but larger, and isn't byte-stable:
   * parsing normalizes the name so a rewrite emits the 1-octet form.  Found
   * by fuzzing: an NS record targeting "." followed by a record owned by
   * ".". */
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;
  struct in_addr     addr;
  addr.s_addr = htonl(0x7F000001);

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_NS,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "."));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, ".",
                                   ARES_REC_TYPE_A, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));
  /* A longer name must not have just its trailing root label replaced by a
   * pointer either: "com." is written as 3com0, not 3com + pointer. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "com.",
                                   ARES_REC_TYPE_A, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));

  unsigned char *msg    = NULL;
  size_t         msglen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  /* header(12) + question 7example3com0 + type/class (17)
   * + NS: owner pointer(2) + fixed(10) + rdata "." (1)
   * + A:  owner "." (1) + fixed(10) + rdata (4)
   * + A:  owner 3com0 (5) + fixed(10) + rdata (4) */
  const size_t root_owner_off = 12 + 17 + 2 + 10 + 1;
  const size_t com_owner_off  = root_owner_off + 1 + 10 + 4;
  EXPECT_EQ(com_owner_off + 5 + 10 + 4, msglen);
  ASSERT_GT(msglen, com_owner_off + 5);
  EXPECT_EQ(0, msg[root_owner_off]);
  const unsigned char com_owner[] = { 3, 'c', 'o', 'm', 0 };
  EXPECT_EQ(0, memcmp(msg + com_owner_off, com_owner, sizeof(com_owner)));

  /* write -> parse -> write must be byte-identical */
  ares_dns_record_t *parsed = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed));
  unsigned char *msg2    = NULL;
  size_t         msg2len = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(parsed, &msg2, &msg2len));
  EXPECT_EQ(msglen, msg2len);
  if (msg2 != NULL && msglen == msg2len) {
    EXPECT_EQ(0, memcmp(msg, msg2, msglen));
  }

  ares_free_string(msg2);
  ares_dns_record_destroy(parsed);
  ares_free_string(msg);

  /* With an earlier root label available as a compression target, a name with
   * an empty label such as "com.." used to be written as 3com + a pointer to
   * that root, bypassing the empty-label check.  It must be rejected exactly
   * as it is when no compression target exists. */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "com.."));
  msg    = NULL;
  msglen = 0;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(nullptr, msg);

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSWriteEscapedDotNotCompressed)
{
  /* A compression pointer may only replace whole labels (RFC 1035 4.1.4).
   * In "a\.com" the "\." is an escaped dot inside the single label "a.com"
   * (RFC 1035 5.1), so it must not be compressed onto an earlier "com".
   * Doing so cut the name to "a\" and made the write fail.  In "a\\.com" the
   * backslash is itself escaped and the dot is a real separator, so that
   * name must still compress onto "com". */
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_add(
                            dnsrec, "com", ARES_REC_TYPE_NS, ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "com",
                                   ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "a\\.com"));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "com",
                                   ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "a\\\\.com"));

  unsigned char *msg    = NULL;
  size_t         msglen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  /* header(12) + question 3com0 + type/class (9)
   * + NS: owner pointer(2) + fixed(10) + rdata 5"a.com"0 (7)
   * + NS: owner pointer(2) + fixed(10) + rdata 2"a\" + pointer to "com" (5) */
  const size_t ns1_rdata_off = 12 + 9 + 2 + 10;
  const size_t ns2_rdata_off = ns1_rdata_off + 7 + 2 + 10;
  EXPECT_EQ(ns2_rdata_off + 5, msglen);
  ASSERT_GE(msglen, ns2_rdata_off + 5);
  const unsigned char ns1_rdata[] = { 5, 'a', '.', 'c', 'o', 'm', 0 };
  EXPECT_EQ(0, memcmp(msg + ns1_rdata_off, ns1_rdata, sizeof(ns1_rdata)));
  const unsigned char ns2_rdata[] = { 2, 'a', '\\', 0xC0, 12 };
  EXPECT_EQ(0, memcmp(msg + ns2_rdata_off, ns2_rdata, sizeof(ns2_rdata)));

  /* write -> parse -> write must be byte-identical */
  ares_dns_record_t *parsed = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed));
  EXPECT_STREQ("a\\.com", ares_dns_rr_get_str(ares_dns_record_rr_get_const(
                                                parsed, ARES_SECTION_ANSWER, 0),
                                              ARES_RR_NS_NSDNAME));
  EXPECT_STREQ("a\\\\.com",
               ares_dns_rr_get_str(
                 ares_dns_record_rr_get_const(parsed, ARES_SECTION_ANSWER, 1),
                 ARES_RR_NS_NSDNAME));
  unsigned char *msg2    = NULL;
  size_t         msg2len = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(parsed, &msg2, &msg2len));
  EXPECT_EQ(msglen, msg2len);
  if (msg2 != NULL && msglen == msg2len) {
    EXPECT_EQ(0, memcmp(msg, msg2, msglen));
  }

  ares_free_string(msg2);
  ares_dns_record_destroy(parsed);
  ares_free_string(msg);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSWriteCompressEqualOnWire)
{
  /* Compression matches names on their wire form (RFC 1035 4.1.4), so names
   * spelled differently in presentation format but equal on the wire share a
   * pointer: "\099om" (a decimal escape for 'c', RFC 1035 5.1) is "com", and
   * "com." differs from "com" only by the explicit root. */
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_add(
                            dnsrec, "com", ARES_REC_TYPE_NS, ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "com.",
                                   ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "\\099om"));

  unsigned char *msg    = NULL;
  size_t         msglen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  /* header(12) + question 3com0 + type/class (9)
   * + NS: owner pointer(2) + fixed(10) + rdata pointer(2) */
  const size_t owner_off = 12 + 9;
  const size_t rdata_off = owner_off + 2 + 10;
  EXPECT_EQ(rdata_off + 2, msglen);
  ASSERT_GE(msglen, rdata_off + 2);
  const unsigned char ptr_to_qname[] = { 0xC0, 12 };
  EXPECT_EQ(0, memcmp(msg + owner_off, ptr_to_qname, sizeof(ptr_to_qname)));
  EXPECT_EQ(0, memcmp(msg + rdata_off, ptr_to_qname, sizeof(ptr_to_qname)));

  /* write -> parse -> write must be byte-identical */
  ares_dns_record_t *parsed = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed));
  unsigned char *msg2    = NULL;
  size_t         msg2len = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(parsed, &msg2, &msg2len));
  EXPECT_EQ(msglen, msg2len);
  if (msg2 != NULL && msglen == msg2len) {
    EXPECT_EQ(0, memcmp(msg, msg2, msglen));
  }

  ares_free_string(msg2);
  ares_dns_record_destroy(parsed);
  ares_free_string(msg);
  ares_dns_record_destroy(dnsrec);
}

/* RFC 6891 6.1.1: a DNS message MUST NOT contain more than one OPT RR and
 * OPT belongs only in the additional section.  The writer must not emit a
 * message that its own parser rejects (multiple OPT) or that changes meaning
 * on a write/parse round trip (misplaced OPT). */
TEST_F(LibraryTest, DNSWriteRejectsInvalidOpt)
{
  ares_dns_record_t *dnsrec = nullptr;
  ares_dns_rr_t     *rr     = nullptr;
  unsigned char     *buf    = nullptr;
  size_t             buflen = 0;

  /* Two OPT records in the additional section. */
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_dns_write(dnsrec, &buf, &buflen));
  EXPECT_EQ(nullptr, buf);
  EXPECT_EQ((size_t)0, buflen);
  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
  dnsrec = nullptr;
  buf    = nullptr;
  buflen = 0;

  /* OPT in the answer section. */
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_dns_write(dnsrec, &buf, &buflen));
  EXPECT_EQ(nullptr, buf);
  EXPECT_EQ((size_t)0, buflen);
  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
  dnsrec = nullptr;
  buf    = nullptr;
  buflen = 0;

  /* OPT in the authority section. */
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_AUTHORITY, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_dns_write(dnsrec, &buf, &buflen));
  EXPECT_EQ(nullptr, buf);
  EXPECT_EQ((size_t)0, buflen);
  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
  dnsrec = nullptr;
  buf    = nullptr;
  buflen = 0;

  /* A single OPT in the additional section remains writable and parses. */
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_OPT_UDP_SIZE, 1232));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));
  ASSERT_NE(nullptr, buf);
  ares_dns_record_t *parsed = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(buf, buflen, 0, &parsed));
  ares_dns_record_destroy(parsed);
  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSWriteOwnerNameNotHostname)
{
  /* Owner names are not necessarily hostnames: any octets may form a label
   * (RFC 2181 section 11).  DNS Service Discovery instance names contain
   * spaces (RFC 6763 section 4.1.1), and the SRV and TXT records for an
   * instance are owned by that name.  The parser accepts such names, and
   * parsed answers are written back out by ares_dns_record_duplicate() (query
   * cache) and for the legacy ares_query()/ares_search()/ares_send()
   * callbacks, so the writer must accept them too.  The SRV owner exactly
   * matches the earlier PTR target; the TXT owner matches nothing earlier. */
  static const unsigned char reply[] = {
    /* Header: id 0x1234, response, 1 question, 1 answer, 2 additional */
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
    /* Question at 12: _ipp._tcp.example.com PTR IN */
    4, '_', 'i', 'p', 'p', 4, '_', 't', 'c', 'p', 7, 'e', 'x', 'a', 'm', 'p',
    'l', 'e', 3, 'c', 'o', 'm', 0, 0x00, 0x0C, 0x00, 0x01,
    /* Answer at 39: PTR, rdata at 51 "My Printer" + pointer to question */
    0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 13, 10,
    'M', 'y', ' ', 'P', 'r', 'i', 'n', 't', 'e', 'r', 0xC0, 0x0C,
    /* Additional at 64: SRV owned by the PTR target (pointer to 51) */
    0xC0, 0x33, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 16, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x77, 7, 'p', 'r', 'i', 'n', 't', 'e', 'r', 0xC0,
    0x16,
    /* Additional at 92: TXT owned by "Other Printer" + pointer to question */
    13, 'O', 't', 'h', 'e', 'r', ' ', 'P', 'r', 'i', 'n', 't', 'e', 'r', 0xC0,
    0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 4, 3, 'a', '=',
    'b'
  };
  ares_dns_record_t *parsed  = NULL;
  ares_dns_record_t *parsed2 = NULL;
  ares_dns_record_t *dup     = NULL;
  unsigned char     *msg     = NULL;
  size_t             msglen  = 0;
  unsigned char     *msg2    = NULL;
  size_t             msg2len = 0;

  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(reply, sizeof(reply), 0, &parsed));
  EXPECT_STREQ("My Printer._ipp._tcp.example.com",
               ares_dns_rr_get_name(ares_dns_record_rr_get_const(
                 parsed, ARES_SECTION_ADDITIONAL, 0)));
  EXPECT_STREQ("Other Printer._ipp._tcp.example.com",
               ares_dns_rr_get_name(ares_dns_record_rr_get_const(
                 parsed, ARES_SECTION_ADDITIONAL, 1)));

  /* Query cache copies records with ares_dns_record_duplicate() */
  dup = ares_dns_record_duplicate(parsed);
  EXPECT_NE(nullptr, dup);
  ares_dns_record_destroy(dup);

  /* write -> parse -> write must succeed and be byte-identical */
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(parsed, &msg, &msglen));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &parsed2));
  EXPECT_STREQ("My Printer._ipp._tcp.example.com",
               ares_dns_rr_get_name(ares_dns_record_rr_get_const(
                 parsed2, ARES_SECTION_ADDITIONAL, 0)));
  EXPECT_STREQ("Other Printer._ipp._tcp.example.com",
               ares_dns_rr_get_name(ares_dns_record_rr_get_const(
                 parsed2, ARES_SECTION_ADDITIONAL, 1)));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(parsed2, &msg2, &msg2len));
  EXPECT_EQ(msglen, msg2len);
  if (msg2 != NULL && msglen == msg2len) {
    EXPECT_EQ(0, memcmp(msg, msg2, msglen));
  }

  ares_free_string(msg2);
  ares_free_string(msg);
  ares_dns_record_destroy(parsed2);
  ares_dns_record_destroy(parsed);
}

TEST_F(LibraryTest, DNSWriteDoubleDotAfterRootRejected)
{
  /* ".." is not a valid name.  An earlier root name must not provide a
   * compression target that lets it be written as a pointer. */
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;
  unsigned char     *msg    = NULL;
  size_t             msglen = 0;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "com",
                                   ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "."));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "com",
                                   ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, ".."));
  EXPECT_EQ(ARES_EBADNAME, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(nullptr, msg);

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSWriteCompressCaseSensitive)
{
  /* DNS 0x20 randomizes the capitalization of query names, so compression
   * must not merge names that differ only in case: "Example.com" after
   * "example.com" is written in full, while "example.com" again is a
   * pointer. */
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;
  struct in_addr     addr;
  addr.s_addr = htonl(0x7F000001);

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "Example.com",
                            ARES_REC_TYPE_A, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_A, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));

  unsigned char *msg    = NULL;
  size_t         msglen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  /* header(12) + question 7example3com0 + type/class (17)
   * + A: owner 7Example3com0 (13) + fixed(10) + rdata(4)
   * + A: owner pointer(2) + fixed(10) + rdata(4) */
  const size_t owner1_off = 12 + 17;
  const size_t owner2_off = owner1_off + 13 + 10 + 4;
  EXPECT_EQ(owner2_off + 2 + 10 + 4, msglen);
  ASSERT_GE(msglen, owner2_off + 2);
  const unsigned char owner1[] = { 7,   'E', 'x', 'a', 'm', 'p', 'l',
                                   'e', 3,   'c', 'o', 'm', 0 };
  EXPECT_EQ(0, memcmp(msg + owner1_off, owner1, sizeof(owner1)));
  const unsigned char owner2[] = { 0xC0, 12 };
  EXPECT_EQ(0, memcmp(msg + owner2_off, owner2, sizeof(owner2)));

  ares_free_string(msg);
  ares_dns_record_destroy(dnsrec);
}

#ifndef CARES_SYMBOL_HIDING
/* Build a query for 1.2.3.4.5.6 IN A with an additional A record owned by the
 * question name, so the additional owner is written as a compression pointer
 * to the QNAME.  Digits carry no case, so DNS 0x20 can't affect comparisons. */
static ares_dns_record_t *BuildAdditionalOwnerQuery(void)
{
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;
  struct in_addr     addr;

  if (ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                             ARES_RCODE_NOERROR) != ARES_SUCCESS) {
    return NULL;
  }
  if (ares_dns_record_query_add(dnsrec, "1.2.3.4.5.6", ARES_REC_TYPE_A,
                                ARES_CLASS_IN) != ARES_SUCCESS ||
      ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL,
                             "1.2.3.4.5.6", ARES_REC_TYPE_A, ARES_CLASS_IN,
                             0) != ARES_SUCCESS ||
      ares_inet_pton(AF_INET, "2.3.4.5", &addr) != 1 ||
      ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr) != ARES_SUCCESS) {
    ares_dns_record_destroy(dnsrec);
    return NULL;
  }
  return dnsrec;
}

/* Parse one TCP-framed message at data[off] and verify the additional
 * section owner expanded back to the question name.  Returns the offset of
 * the next frame. */
static size_t CheckAdditionalOwnerFrame(const unsigned char *data, size_t len,
                                        size_t off)
{
  size_t             msg_len;
  ares_dns_record_t *parsed = NULL;

  EXPECT_LE(off + 2, len);
  if (off + 2 > len) {
    return len;
  }
  msg_len = ((size_t)data[off] << 8) | data[off + 1];
  EXPECT_LE(off + 2 + msg_len, len);
  if (off + 2 + msg_len > len) {
    return len;
  }

  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(data + off + 2, msg_len, 0, &parsed));
  if (parsed != NULL) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(parsed, ARES_SECTION_ADDITIONAL, 0);
    EXPECT_NE(nullptr, rr);
    if (rr != NULL) {
      EXPECT_STREQ("1.2.3.4.5.6", ares_dns_rr_get_name(rr));
    }
    ares_dns_record_destroy(parsed);
  }
  return off + 2 + msg_len;
}

/* RAW_RR supplies its own type.  OPT carries an extended response code,
 * version and flags in the TTL field (RFC 6891 6.1.3).  Only the ordinary
 * record's TTL should be aged, even with a partially consumed queue. */
TEST_F(LibraryTest, DNSWriteBufTCPRawAndOpt)
{
  const unsigned char expected[] = {
    0xbb, 0x00, 0x24, /* queued byte, TCP length */
    0x12, 0x34, 0x80, 0x07, 0,    0, 0, 1,    0,  0, 0, 1,          /* header */
    0,    0xfd, 0xe8, 0,    1,    0, 0, 0,    40, 0, 2, 0xde, 0xad, /* RAW_RR */
    0,    0,    41,   0x04, 0xd0, 1, 0, 0x80, 0,  0, 0              /* OPT */
  };
  const unsigned char raw[]  = { 0xde, 0xad };
  ares_dns_record_t  *dnsrec = nullptr;
  ares_dns_rr_t      *rr     = nullptr;
  ares_buf_t         *buf    = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append_be16(buf, 0xaabb));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, 1));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_BADCOOKIE));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "",
                                   ARES_REC_TYPE_RAW_RR, ARES_CLASS_IN, 42));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_RAW_RR_TYPE, 0xfde8));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_bin(rr, ARES_RR_RAW_RR_DATA, raw, sizeof(raw)));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_OPT_UDP_SIZE, 1232));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_OPT_FLAGS, 0x8000));
  ares_dns_record_ttl_decrement(dnsrec, 2);

  ASSERT_EQ(ARES_SUCCESS, ares_dns_write_buf_tcp(dnsrec, buf));
  size_t               len  = 0;
  const unsigned char *data = ares_buf_peek(buf, &len);
  ASSERT_EQ(sizeof(expected), len);
  EXPECT_EQ(0, memcmp(data, expected, len));
  ares_buf_destroy(buf);
  ares_dns_record_destroy(dnsrec);
}

/* Two queries queued back to back in one connection buffer, as
 * ares_conn_query_write() does.  Compression offsets count from the start of
 * each DNS message (RFC 1035 4.1.4), not from the start of the buffer, so both
 * frames must parse back with the additional owner intact. */
TEST_F(LibraryTest, DNSWriteBufTCPBackToBackFrames)
{
  ares_dns_record_t *dnsrec = BuildAdditionalOwnerQuery();
  ASSERT_NE(nullptr, dnsrec);

  ares_buf_t *buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write_buf_tcp(dnsrec, buf));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write_buf_tcp(dnsrec, buf));

  size_t               len  = 0;
  const unsigned char *data = ares_buf_peek(buf, &len);
  size_t               off  = 0;

  off = CheckAdditionalOwnerFrame(data, len, off);
  EXPECT_LT(off, len);
  off = CheckAdditionalOwnerFrame(data, len, off);
  EXPECT_EQ(len, off);

  ares_buf_destroy(buf);
  ares_dns_record_destroy(dnsrec);
}

/* A buffer already holding more than 0x3FFF bytes of queued data must not
 * prevent compression of a small message appended to it: the 14-bit pointer
 * limit applies to the offset within the message, not within the buffer. */
TEST_F(LibraryTest, DNSWriteBufTCPLargePrefixKeepsCompression)
{
  ares_dns_record_t *dnsrec = BuildAdditionalOwnerQuery();
  ASSERT_NE(nullptr, dnsrec);

  const size_t prefix_len = 0x4000 + 7;
  ares_buf_t  *buf        = ares_buf_create();
  ASSERT_NE(nullptr, buf);
  for (size_t i = 0; i < prefix_len; i++) {
    ASSERT_EQ(ARES_SUCCESS, ares_buf_append_byte(buf, 0xAA));
  }
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write_buf_tcp(dnsrec, buf));

  size_t               len  = 0;
  const unsigned char *data = ares_buf_peek(buf, &len);
  EXPECT_EQ(len, CheckAdditionalOwnerFrame(data, len, prefix_len));

  /* 12 byte header, 13 byte QNAME, 4 byte QTYPE/QCLASS: the additional owner
   * starts at message offset 29 and must be a pointer to the QNAME at 12. */
  ASSERT_GT(len, prefix_len + 2 + 30);
  const unsigned char *msg = data + prefix_len + 2;
  EXPECT_EQ(0xC0, msg[29]);
  EXPECT_EQ(0x0C, msg[30]);

  ares_buf_destroy(buf);
  ares_dns_record_destroy(dnsrec);
}

/* Messages for encrypted connections are padded to a multiple of 128 octets,
 * unless that makes them larger than 64k.  The record is not changed. */
TEST_F(LibraryTest, DNSWriteBufTCPPadded)
{
  const struct {
    size_t opt_len; /* length of another EDNS option */
    size_t msg_len;
  } cases[] = {
    { 0,     128   },
    { 76,    128   },
    { 77,    256   },
    { 65356, 65408 },
    { 65357, 65405 }, /* no room for padding */
  };

  for (const auto &c : cases) {
    const std::vector<unsigned char> opt(c.opt_len, 'x');
    ares_dns_record_t               *dnsrec = nullptr;
    ares_buf_t                      *buf    = ares_buf_create();
    ASSERT_NE(nullptr, buf);
    ASSERT_EQ(ARES_SUCCESS, ares_dns_record_create_query(
                              &dnsrec, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, 0, ARES_FLAG_RD, 1232));
    ares_dns_rr_t *rr = ares_dns_get_opt_rr(dnsrec);
    EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS, 65001,
                                                opt.data(), opt.size()));

    /* The padding doesn't depend on what is in the buffer before */
    for (size_t i = 1; i <= 2; i++) {
      EXPECT_EQ(ARES_SUCCESS, ares_dns_write_buf_tcp_padded(dnsrec, buf));
      EXPECT_EQ(i * (c.msg_len + 2), ares_buf_len(buf));
    }
    EXPECT_EQ((size_t)1, ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS));

    ares_buf_destroy(buf);
    ares_dns_record_destroy(dnsrec);
  }
}

/* The datagrams a UDP connection sends, or none while the socket is blocked */
struct DatagramSink {
  bool                                    blocked;
  std::vector<std::vector<unsigned char>> sent;
};

static ares_ssize_t DatagramSendto(ares_socket_t sock, const void *buffer,
                                   size_t length, int flags,
                                   const struct sockaddr *address,
                                   ares_socklen_t address_len, void *user_data)
{
  DatagramSink        *sink = (DatagramSink *)user_data;
  const unsigned char *data = (const unsigned char *)buffer;
  (void)sock;
  (void)flags;
  (void)address;
  (void)address_len;

  if (sink->blocked) {
#  ifdef _WIN32
    WSASetLastError(WSAEWOULDBLOCK);
#  else
    errno = EWOULDBLOCK;
#  endif
    return -1;
  }
  sink->sent.push_back(std::vector<unsigned char>(data, data + length));
  return (ares_ssize_t)length;
}

static ares_status_t DatagramQueue(ares_conn_t *conn, unsigned short len,
                                   const std::vector<unsigned char> &msg)
{
  ares_status_t status = ares_buf_append_be16(conn->out_buf, len);
  if (status != ARES_SUCCESS) {
    return status;
  }
  return ares_buf_append(conn->out_buf, msg.data(), msg.size());
}

/* A message waits in the buffer of its connection behind its 2 byte length.
 * Over UDP every message is sent in its own datagram, without the length, and
 * a message that is shorter than its length must not be sent. */
TEST_F(LibraryTest, ConnFlushUDPLength)
{
  const std::vector<unsigned char> msg1 = { 1, 2, 3 };
  const std::vector<unsigned char> msg2 = { 4, 5, 6, 7, 8 };
  struct ares_socket_functions_ex  funcs;
  DatagramSink                     sink;
  struct ares_options              opts;
  ares_channel_t                  *channel = nullptr;
  ares_conn_t                     *conn;

  memset(&funcs, 0, sizeof(funcs));
  funcs.version = 1;
  funcs.asocket = [](int, int, int, void *) -> ares_socket_t { return 100; };
  funcs.aclose  = [](ares_socket_t, void *) -> int { return 0; };
  funcs.asetsockopt = [](ares_socket_t, ares_socket_opt_t, const void *,
                         ares_socklen_t, void *) -> int { return 0; };
  funcs.aconnect    = [](ares_socket_t, const struct sockaddr *, ares_socklen_t,
                         unsigned int, void *) -> int { return 0; };
  funcs.arecvfrom = [](ares_socket_t, void *, size_t, int, struct sockaddr *,
                       ares_socklen_t *, void *) -> ares_ssize_t { return -1; };
  funcs.asendto   = DatagramSendto;
  sink.blocked    = false;

  /* Sending a query opens the connection */
  memset(&opts, 0, sizeof(opts));
  opts.flags = ARES_FLAG_NOSEARCH;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, ARES_OPT_FLAGS));
  EXPECT_EQ(ARES_SUCCESS, ares_set_socket_functions_ex(channel, &funcs, &sink));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, "127.0.0.1"));
  ares_query_dnsrec(
    channel, "example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *, ares_status_t, size_t, const ares_dns_record_t *) {}, NULL,
    NULL);
  conn = ares_conn_from_fd(channel, 100);
  ASSERT_NE(nullptr, conn);
  EXPECT_EQ((size_t)1, sink.sent.size());
  EXPECT_EQ((size_t)0, ares_buf_len(conn->out_buf));
  sink.sent.clear();

  /* The library only flushes a connection inside one of its public calls */
  ares_deferred_cb_enter(channel);

  /* Everything stays in the buffer, lengths included, while it can't be sent */
  sink.blocked = true;
  EXPECT_EQ(ARES_SUCCESS, DatagramQueue(conn, 3, msg1));
  EXPECT_EQ(ARES_SUCCESS, DatagramQueue(conn, 5, msg2));
  EXPECT_EQ(ARES_SUCCESS, ares_conn_flush(conn));
  EXPECT_EQ((size_t)12, ares_buf_len(conn->out_buf));
  sink.blocked = false;
  EXPECT_EQ(ARES_SUCCESS, ares_conn_flush(conn));
  EXPECT_EQ((size_t)0, ares_buf_len(conn->out_buf));
  ASSERT_EQ((size_t)2, sink.sent.size());
  EXPECT_EQ(msg1, sink.sent[0]);
  EXPECT_EQ(msg2, sink.sent[1]);
  sink.sent.clear();

  /* The second message is one byte shorter than its length */
  EXPECT_EQ(ARES_SUCCESS, DatagramQueue(conn, 3, msg1));
  EXPECT_EQ(ARES_SUCCESS, DatagramQueue(conn, 6, msg2));
  EXPECT_EQ(ARES_EFORMERR, ares_conn_flush(conn));
  EXPECT_EQ((size_t)7, ares_buf_len(conn->out_buf));
  ASSERT_EQ((size_t)1, sink.sent.size());
  EXPECT_EQ(msg1, sink.sent[0]);

  ares_deferred_cb_leave(channel);
  ares_destroy(channel);
}
#endif /* !CARES_SYMBOL_HIDING */

#ifndef CARES_SYMBOL_HIDING
/* Regression coverage for the zero-length salt/type-bitmap code paths in
* NSEC3 and NSEC3PARAM (empty non-terminal / opt-out per RFC 5155 7.1),
* which the parser represents via ares_dns_rr_set_bin_own(..., NULL, 0).
* That internal API isn't exported from shared builds with symbol hiding
* enabled, so this test is skipped in that configuration. */
TEST_F(LibraryTest, DNSRecordNSEC3EmptyFields) {
 ares_dns_record_t *dnsrec = NULL;
 ares_dns_rr_t     *rr     = NULL;

 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                           ARES_RCODE_NOERROR));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_NSEC3,
                              ARES_CLASS_IN));

 /* NSEC3 with empty salt and empty type bitmap. */
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER,
     "def456.example.com", ARES_REC_TYPE_NSEC3, ARES_CLASS_IN, 86400));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_u8(rr, ARES_RR_NSEC3_HASH_ALGORITHM,
     ARES_NSEC3_HASH_SHA1));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_u8(rr, ARES_RR_NSEC3_FLAGS, 1));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_u16(rr, ARES_RR_NSEC3_ITERATIONS, 10));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_bin_own(rr, ARES_RR_NSEC3_SALT, NULL, 0));
 const unsigned char nsec3_next[] = {
   0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5, 0x4d, 0xf0, 0x34, 0xb9,
   0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e };
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_bin(rr, ARES_RR_NSEC3_NEXT_HASHED_OWNER, nsec3_next,
     sizeof(nsec3_next)));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_bin_own(rr, ARES_RR_NSEC3_TYPE_BIT_MAPS, NULL, 0));

 /* NSEC3PARAM with empty salt. */
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER,
     "example.com", ARES_REC_TYPE_NSEC3PARAM, ARES_CLASS_IN, 0));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_u8(rr, ARES_RR_NSEC3PARAM_HASH_ALGORITHM,
     ARES_NSEC3_HASH_SHA1));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_u8(rr, ARES_RR_NSEC3PARAM_FLAGS, 0));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_u16(rr, ARES_RR_NSEC3PARAM_ITERATIONS, 10));
 EXPECT_EQ(ARES_SUCCESS,
   ares_dns_rr_set_bin_own(rr, ARES_RR_NSEC3PARAM_SALT, NULL, 0));

 /* Write and re-parse to exercise the write-side empty-length paths too. */
 unsigned char *buf    = NULL;
 size_t         buflen = 0;
 EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));

 ares_dns_record_t *parsed = NULL;
 EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(buf, buflen, 0, &parsed));

 rr = ares_dns_record_rr_get(parsed, ARES_SECTION_ANSWER, 0);
 EXPECT_EQ(ARES_REC_TYPE_NSEC3, ares_dns_rr_get_type(rr));
 {
   size_t len = 1;
   ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_SALT, &len);
   EXPECT_EQ((size_t)0, len);
 }
 {
   size_t len = 1;
   ares_dns_rr_get_bin(rr, ARES_RR_NSEC3_TYPE_BIT_MAPS, &len);
   EXPECT_EQ((size_t)0, len);
 }

 rr = ares_dns_record_rr_get(parsed, ARES_SECTION_ANSWER, 1);
 EXPECT_EQ(ARES_REC_TYPE_NSEC3PARAM, ares_dns_rr_get_type(rr));
 {
   size_t len = 1;
   ares_dns_rr_get_bin(rr, ARES_RR_NSEC3PARAM_SALT, &len);
   EXPECT_EQ((size_t)0, len);
 }

 ares_free(buf);
 ares_dns_record_destroy(parsed);
 ares_dns_record_destroy(dnsrec);
}
#endif /* !CARES_SYMBOL_HIDING */

TEST_F(LibraryTest, DNSRecordCaaEmptyValue)
{
  ares_dns_record_t *dnsrec = nullptr;
  ares_dns_rr_t     *rr     = nullptr;
  unsigned char     *buf    = nullptr;
  size_t             buflen = 0;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_CAA,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_CAA, ARES_CLASS_IN, 3600));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u8(rr, ARES_RR_CAA_CRITICAL, 0));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_CAA_TAG, "issue"));

  /* Writing a CAA RR before ARES_RR_CAA_VALUE is set must fail. */
  EXPECT_EQ(ARES_EFORMERR, ares_dns_write(dnsrec, &buf, &buflen));
  EXPECT_EQ(nullptr, buf);

  /* RFC 8659 section 4.1 defines Value as the remainder of the RDATA with no
   * minimum length, and an empty issue value is valid under section 4.2. */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(rr, ARES_RR_CAA_VALUE,
                                              (const unsigned char *)"", 0));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));
  ASSERT_NE(nullptr, buf);

  ares_dns_record_t *parsed = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(buf, buflen, 0, &parsed));
  ASSERT_NE(nullptr, parsed);

  ares_dns_record_t *dup = ares_dns_record_duplicate(parsed);
  ASSERT_NE(nullptr, dup);

  for (ares_dns_record_t *rec : { parsed, dup }) {
    size_t               len = 1;
    const unsigned char *val;
    rr = ares_dns_record_rr_get(rec, ARES_SECTION_ANSWER, 0);
    ASSERT_NE(nullptr, rr);
    EXPECT_EQ(ARES_REC_TYPE_CAA, ares_dns_rr_get_type(rr));
    EXPECT_STREQ("issue", ares_dns_rr_get_str(rr, ARES_RR_CAA_TAG));
    val = ares_dns_rr_get_bin(rr, ARES_RR_CAA_VALUE, &len);
    ASSERT_NE(nullptr, val);
    EXPECT_EQ((size_t)0, len);
    EXPECT_STREQ("", (const char *)val);
  }

  ares_free_string(buf);
  ares_dns_record_destroy(dup);
  ares_dns_record_destroy(parsed);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSRecordCaaEmptyTag)
{
  ares_dns_record_t  *dnsrec  = nullptr;
  ares_dns_rr_t      *rr      = nullptr;
  unsigned char      *buf     = nullptr;
  size_t              buflen  = 0;
  const unsigned char value[] = "letsencrypt.org";

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "example.com", ARES_REC_TYPE_CAA,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_CAA, ARES_CLASS_IN, 3600));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u8(rr, ARES_RR_CAA_CRITICAL, 0));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(rr, ARES_RR_CAA_VALUE, value,
                                              sizeof(value) - 1));

  /* RFC 8659 section 4.1: the tag length MUST be at least 1. */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_CAA_TAG, ""));
  EXPECT_EQ(ARES_EFORMERR, ares_dns_write(dnsrec, &buf, &buflen));
  EXPECT_EQ(nullptr, buf);

  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_CAA_TAG, "issue"));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));
  ASSERT_NE(nullptr, buf);

  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSRecordRejectsInvalidBinaryInput) {
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t     *rr     = NULL;
  unsigned char      data[] = { 'x' };

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_RD,
      ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_TXT, ARES_CLASS_IN, 60));
  EXPECT_EQ(ARES_ENOMEM,
    ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA, data, SIZE_MAX));
  EXPECT_EQ(ARES_EFORMERR,
    ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA, NULL, 1));

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_CAA, ARES_CLASS_IN, 60));
  EXPECT_EQ(ARES_ENOMEM,
    ares_dns_rr_set_bin(rr, ARES_RR_CAA_VALUE, data, SIZE_MAX));
  EXPECT_EQ(ARES_EFORMERR,
    ares_dns_rr_set_bin(rr, ARES_RR_CAA_VALUE, NULL, 1));
  EXPECT_EQ(ARES_EFORMERR,
    ares_dns_rr_set_bin(rr, ARES_RR_CAA_TAG, data, sizeof(data)));

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
      ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_ENOMEM,
    ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS, 3, data, SIZE_MAX));
  EXPECT_EQ(ARES_EFORMERR,
    ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS, 3, NULL, 1));

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, DNSParseFlags) {
  ares_dns_record_t   *dnsrec = NULL;
  ares_dns_rr_t       *rr     = NULL;
  struct in_addr       addr;
  unsigned char       *msg    = NULL;
  size_t               msglen = 0;

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_create(&dnsrec, 0x1234,
      ARES_FLAG_QR|ARES_FLAG_AA|ARES_FLAG_RD|ARES_FLAG_RA,
      ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  /* == Question == */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_query_add(dnsrec, "example.com",
      ARES_REC_TYPE_ANY,
      ARES_CLASS_IN));

  /* == Answer == */
  /* A */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
      ARES_REC_TYPE_A, ARES_CLASS_IN, 300));
  EXPECT_LT(0, ares_inet_pton(AF_INET, "1.1.1.1", &addr));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));
  /* TLSA */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER,
      "_443._tcp.example.com", ARES_REC_TYPE_TLSA, ARES_CLASS_IN, 86400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_TLSA_CERT_USAGE, ARES_TLSA_USAGE_CA));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_TLSA_SELECTOR, ARES_TLSA_SELECTOR_FULL));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u8(rr, ARES_RR_TLSA_MATCH, ARES_TLSA_MATCH_SHA256));
  const unsigned char tlsa[] = {
    0xd2, 0xab, 0xde, 0x24, 0x0d, 0x7c, 0xd3, 0xee, 0x6b, 0x4b, 0x28, 0xc5,
    0x4d, 0xf0, 0x34, 0xb9, 0x79, 0x83, 0xa1, 0xd1, 0x6e, 0x8a, 0x41, 0x0e,
    0x45, 0x61, 0xcb, 0x10, 0x66, 0x18, 0xe9, 0x71 };
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_bin(rr, ARES_RR_TLSA_DATA, tlsa, sizeof(tlsa)));

  /* == Authority == */
  /* NS */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_AUTHORITY, "example.com",
      ARES_REC_TYPE_NS, ARES_CLASS_IN, 38400));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, "ns1.example.com"));

  /* == Additional */
  /* PTR -- doesn't make sense, but ok */
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "example.com",
      ARES_REC_TYPE_PTR, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_str(rr, ARES_RR_PTR_DNAME, "b.example.com"));

  /* Write */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));

  /* Cleanup - before reuse */
  ares_dns_record_destroy(dnsrec);

  /* Parse "base" type records (1035) */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, ARES_DNS_PARSE_AN_BASE_RAW |
    ARES_DNS_PARSE_NS_BASE_RAW | ARES_DNS_PARSE_AR_BASE_RAW, &dnsrec));

  EXPECT_EQ(1, ares_dns_record_query_cnt(dnsrec));
  EXPECT_EQ(2, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));
  EXPECT_EQ(1, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_AUTHORITY));
  EXPECT_EQ(1, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ADDITIONAL));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ANSWER, 0);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ANSWER, 1);
  EXPECT_EQ(ARES_REC_TYPE_TLSA, ares_dns_rr_get_type(rr));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_AUTHORITY, 0);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 0);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));

  /* Cleanup - before reuse */

  ares_dns_record_destroy(dnsrec);

  /* Parse later RFCs (no name compression) type records */

  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, ARES_DNS_PARSE_AN_EXT_RAW |
    ARES_DNS_PARSE_NS_EXT_RAW | ARES_DNS_PARSE_AR_EXT_RAW, &dnsrec));

  EXPECT_EQ(1, ares_dns_record_query_cnt(dnsrec));
  EXPECT_EQ(2, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));
  EXPECT_EQ(1, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_AUTHORITY));
  EXPECT_EQ(1, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ADDITIONAL));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ANSWER, 0);
  EXPECT_EQ(ARES_REC_TYPE_A, ares_dns_rr_get_type(rr));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ANSWER, 1);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_AUTHORITY, 0);
  EXPECT_EQ(ARES_REC_TYPE_NS, ares_dns_rr_get_type(rr));

  rr = ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 0);
  EXPECT_EQ(ARES_REC_TYPE_PTR, ares_dns_rr_get_type(rr));

  ares_dns_record_destroy(dnsrec);
  ares_free_string(msg); msg = NULL;
}

TEST_F(LibraryTest, ArrayMisuse) {
  EXPECT_EQ(NULL, ares_array_create(0, NULL));
  ares_array_destroy(NULL);
  EXPECT_EQ(NULL, ares_array_finish(NULL, NULL));
  EXPECT_EQ(0, ares_array_len(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_insert_at(NULL, NULL, 0));
  EXPECT_NE(ARES_SUCCESS, ares_array_insertdata_at(NULL, 0, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_insert_last(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_insertdata_last(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_insert_first(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_insertdata_first(NULL, NULL));
  EXPECT_EQ(NULL, ares_array_at(NULL, 0));
  EXPECT_EQ(NULL, ares_array_first(NULL));
  EXPECT_EQ(NULL, ares_array_last(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_claim_at(NULL, 0, NULL, 0));
  EXPECT_NE(ARES_SUCCESS, ares_array_remove_at(NULL, 0));
  EXPECT_NE(ARES_SUCCESS, ares_array_remove_first(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_remove_last(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_sort(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_array_set_size(NULL, 0));

  /* Overflow in the size calculation must be rejected, not wrapped */
  ares_array_t *overflow_array = ares_array_create((SIZE_MAX / 2) + 1, NULL);
  EXPECT_NE((void *)NULL, overflow_array);
  EXPECT_EQ(ARES_ENOMEM, ares_array_set_size(overflow_array, 2));
  EXPECT_EQ(ARES_ENOMEM, ares_array_set_size(overflow_array, SIZE_MAX));
  ares_array_destroy(overflow_array);

  /* Overflow must also be rejected in the malloc-style wrapper, and in
   * the original-size arm of the realloc wrapper */
  EXPECT_EQ(NULL, ares_malloc_zero_array(SIZE_MAX, 2));
  EXPECT_EQ(NULL, ares_malloc_zero_array(2, SIZE_MAX));
  EXPECT_EQ(NULL, ares_realloc_zero_array(NULL, SIZE_MAX, 1, 2));
  EXPECT_EQ(NULL, ares_malloc_array(SIZE_MAX, 2));
  EXPECT_EQ(NULL, ares_malloc_array(2, SIZE_MAX));
  EXPECT_EQ(NULL, ares_realloc_array(NULL, SIZE_MAX, 2));
  EXPECT_EQ(NULL, ares_realloc_array(NULL, 2, SIZE_MAX));
}

TEST_F(LibraryTest, ArrayAlloc) {
  unsigned int *arr;
  unsigned int *grown;
  size_t        i;

  arr = (unsigned int *)ares_malloc_array(4, sizeof(*arr));
  ASSERT_NE((void *)NULL, arr);
  for (i = 0; i < 4; i++) {
    arr[i] = (unsigned int)i;
  }

  /* A rejected resize must leave the original array intact and owned by the
   * caller, exactly like a failed realloc() */
  EXPECT_EQ(NULL, ares_realloc_array(arr, SIZE_MAX, sizeof(*arr)));
  EXPECT_EQ(NULL, ares_realloc_array(arr, 0, sizeof(*arr)));
  EXPECT_EQ(NULL, ares_realloc_zero_array(arr, 4, 0, sizeof(*arr)));
  for (i = 0; i < 4; i++) {
    EXPECT_EQ((unsigned int)i, arr[i]);
  }

  grown = (unsigned int *)ares_realloc_array(arr, 8, sizeof(*arr));
  ASSERT_NE((void *)NULL, grown);
  arr = grown;
  for (i = 0; i < 4; i++) {
    EXPECT_EQ((unsigned int)i, arr[i]);
  }
  ares_free(arr);

  /* NULL behaves like a fresh allocation */
  arr = (unsigned int *)ares_realloc_array(NULL, 2, sizeof(*arr));
  ASSERT_NE((void *)NULL, arr);
  ares_free(arr);
}

#if defined(__OPTIMIZE__) && __has_attribute(__alloc_size__)
/* The compiler skips the bounds checks of _FORTIFY_SOURCE for a buffer whose
 * size it doesn't know */
TEST_F(LibraryTest, AllocSizeKnownToCompiler)
{
  void *ptr;

  ptr = ares_malloc(10);
  EXPECT_EQ((size_t)10, __builtin_object_size(ptr, 0));
  ptr = ares_realloc(ptr, 20);
  EXPECT_EQ((size_t)20, __builtin_object_size(ptr, 0));
  ptr = ares_realloc_zero(ptr, 20, 30);
  EXPECT_EQ((size_t)30, __builtin_object_size(ptr, 0));
  ptr = ares_realloc_array(ptr, 5, 8);
  EXPECT_EQ((size_t)40, __builtin_object_size(ptr, 0));
  ptr = ares_realloc_zero_array(ptr, 5, 10, 8);
  EXPECT_EQ((size_t)80, __builtin_object_size(ptr, 0));
  ares_free(ptr);

  ptr = ares_malloc_zero(10);
  EXPECT_EQ((size_t)10, __builtin_object_size(ptr, 0));
  ares_free(ptr);
  ptr = ares_malloc_array(5, 8);
  EXPECT_EQ((size_t)40, __builtin_object_size(ptr, 0));
  ares_free(ptr);
  ptr = ares_malloc_zero_array(5, 8);
  EXPECT_EQ((size_t)40, __builtin_object_size(ptr, 0));
  ares_free(ptr);
}
#endif

/* Choose num so that num * sizeof(char *) wraps to exactly
 * 2 * sizeof(char *) on any size_t width, then arm an allocation failure for
 * that wrapped size.  An unchecked multiplication hands the wrapped size to
 * the allocator and consumes the armed failure (safely returning NULL); a
 * checked one rejects the request before the allocator is ever called. */
static const size_t wrapped_array_size = 2 * sizeof(char *);
static const size_t wrapping_array_num = (SIZE_MAX / sizeof(char *)) + 3;

TEST_F(LibraryTest, ArrayAllocOverflowNeverReachesAllocator) {
  void *ptr = NULL;

  SetAllocSizeFail(wrapped_array_size);
  EXPECT_EQ(NULL, ares_malloc_array(wrapping_array_num, sizeof(char *)));
  EXPECT_EQ(NULL, ares_malloc_zero_array(wrapping_array_num, sizeof(char *)));
  EXPECT_EQ(NULL, ares_realloc_array(ptr, wrapping_array_num, sizeof(char *)));
  EXPECT_EQ(NULL, ares_realloc_zero_array(ptr, 0, wrapping_array_num,
                                          sizeof(char *)));
  EXPECT_TRUE(AllocSizeFailPending(wrapped_array_size));
}

#if SIZE_MAX <= 0xFFFFFFFFUL
/* Same check driven through the public API.  ares_options.nsort is an int
 * supplied by the application, and on a 32-bit size_t
 * nsort * sizeof(struct apattern) can wrap while nsort still fits in an int.
 * Pick nsort so the product wraps to a small, distinctive size and arm a
 * failure for exactly that size.  Without the overflow check the allocator is
 * asked for the wrapped size, and the copy loop that follows would write
 * nsort entries into it; with the check, init fails before allocating. */
TEST_F(LibraryTest, InitSortlistCountOverflow) {
  struct ares_options opts;
  struct apattern     pattern;
  ares_channel_t     *channel = NULL;
  size_t              nsort;
  size_t              wrapped;

  nsort   = (SIZE_MAX / sizeof(struct apattern)) + 1 + 1000;
  wrapped = nsort * sizeof(struct apattern); /* wraps by construction */
  ASSERT_LE(nsort, (size_t)INT_MAX);
  ASSERT_LT(wrapped, nsort);

  memset(&opts, 0, sizeof(opts));
  memset(&pattern, 0, sizeof(pattern));
  opts.nsort    = (int)nsort;
  opts.sortlist = &pattern;

  SetAllocSizeFail(wrapped);
  EXPECT_EQ(ARES_ENOMEM,
            ares_init_options(&channel, &opts, ARES_OPT_SORTLIST));
  EXPECT_EQ(nullptr, channel);
  EXPECT_TRUE(AllocSizeFailPending(wrapped));
}
#endif

/* Const buffers store the caller's length without copying, so a length of
 * SIZE_MAX can be set up without allocating that many bytes.  The dup helpers
 * must reject len + 1 before they allocate or scan.  The wrapped size is 0;
 * arming a failure for that size shows the allocator was not asked for it.
 */
TEST_F(LibraryTest, BufFetchDupNulOverflow)
{
  const unsigned char byte = 'A';
  ares_buf_t         *buf;
  char               *str   = reinterpret_cast<char *>(1);
  unsigned char      *raw   = reinterpret_cast<unsigned char *>(1);
  const unsigned char abc[] = { 'a', 'b', 'c' };

  buf = ares_buf_create_const(&byte, SIZE_MAX);
  ASSERT_NE(nullptr, buf);
  SetAllocSizeFail(0);
  EXPECT_EQ(ARES_ENOMEM, ares_buf_fetch_str_dup(buf, SIZE_MAX, &str,
                                                ARES_BUF_CHARSET_ASCII));
  EXPECT_EQ(reinterpret_cast<char *>(1), str);
  EXPECT_TRUE(AllocSizeFailPending(0));
  ares_buf_destroy(buf);
  ClearFails();

  str = reinterpret_cast<char *>(1);
  buf = ares_buf_create_const(&byte, SIZE_MAX);
  ASSERT_NE(nullptr, buf);
  ares_buf_tag(buf);
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, SIZE_MAX));
  SetAllocSizeFail(0);
  EXPECT_EQ(ARES_ENOMEM,
            ares_buf_tag_fetch_strdup(buf, &str, ARES_BUF_CHARSET_ASCII));
  EXPECT_EQ(reinterpret_cast<char *>(1), str);
  EXPECT_TRUE(AllocSizeFailPending(0));
  ares_buf_destroy(buf);
  ClearFails();

  raw = reinterpret_cast<unsigned char *>(1);
  buf = ares_buf_create_const(&byte, SIZE_MAX);
  ASSERT_NE(nullptr, buf);
  SetAllocSizeFail(0);
  EXPECT_EQ(ARES_ENOMEM,
            ares_buf_fetch_bytes_dup(buf, SIZE_MAX, ARES_TRUE, &raw));
  EXPECT_EQ(reinterpret_cast<unsigned char *>(1), raw);
  EXPECT_TRUE(AllocSizeFailPending(0));
  ares_buf_destroy(buf);
  ClearFails();

  /* Without a NUL, len itself does not wrap, so the allocator is asked for
   * SIZE_MAX and the out-pointer is cleared by the failed allocation. */
  raw = reinterpret_cast<unsigned char *>(1);
  buf = ares_buf_create_const(&byte, SIZE_MAX);
  ASSERT_NE(nullptr, buf);
  SetAllocSizeFail(SIZE_MAX);
  EXPECT_EQ(ARES_ENOMEM,
            ares_buf_fetch_bytes_dup(buf, SIZE_MAX, ARES_FALSE, &raw));
  EXPECT_EQ(nullptr, raw);
  EXPECT_FALSE(AllocSizeFailPending(SIZE_MAX));
  ares_buf_destroy(buf);

  buf = ares_buf_create_const(abc, sizeof(abc));
  ASSERT_NE(nullptr, buf);
  raw = reinterpret_cast<unsigned char *>(1);
  EXPECT_EQ(ARES_EBADRESP, ares_buf_fetch_bytes_dup(buf, 0, ARES_FALSE, &raw));
  EXPECT_EQ(reinterpret_cast<unsigned char *>(1), raw);

  raw = NULL;
  EXPECT_EQ(ARES_SUCCESS, ares_buf_fetch_bytes_dup(buf, 0, ARES_TRUE, &raw));
  ASSERT_NE(nullptr, raw);
  EXPECT_EQ('\0', raw[0]);
  EXPECT_EQ(sizeof(abc), ares_buf_len(buf));
  ares_free(raw);

  raw = NULL;
  EXPECT_EQ(ARES_SUCCESS,
            ares_buf_fetch_bytes_dup(buf, sizeof(abc), ARES_TRUE, &raw));
  ASSERT_NE(nullptr, raw);
  EXPECT_EQ(0, memcmp(raw, abc, sizeof(abc)));
  EXPECT_EQ('\0', raw[sizeof(abc)]);
  ares_free(raw);

  /* At EOF ares_buf_fetch() returns NULL; zero-length fetch with NUL
   * termination must still return "" without calling memcpy on NULL. */
  raw = NULL;
  EXPECT_EQ(ARES_SUCCESS, ares_buf_fetch_bytes_dup(buf, 0, ARES_TRUE, &raw));
  ASSERT_NE(nullptr, raw);
  EXPECT_EQ('\0', raw[0]);
  ares_free(raw);
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, BufParseEmptyDnsBinstrAllocFail)
{
  const unsigned char wire[]   = { 0 };
  unsigned char       sentinel = 42;
  unsigned char      *out      = &sentinel;
  size_t              len      = 99;
  ares_buf_t         *buf      = ares_buf_create_const(wire, sizeof(wire));
  ASSERT_NE(nullptr, buf);

  SetAllocFail(2);  // Temporary buffer succeeds; finishing it fails.
  EXPECT_EQ(ARES_ENOMEM,
            ares_buf_parse_dns_binstr(buf, sizeof(wire), &out, &len));
  EXPECT_EQ(&sentinel, out);
  EXPECT_EQ((size_t)99, len);
  EXPECT_EQ((size_t)1, ares_buf_get_position(buf));
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, BufFetchNumDec)
{
  static const struct {
    const char   *in;
    size_t        max;
    ares_status_t status;
    size_t        num;
    size_t        left;  // bytes not consumed
  } cases[] = {
    { "0",                       255,        ARES_SUCCESS, 0,          0  },
    { "255",                     255,        ARES_SUCCESS, 255,        0  },
    { "256",                     255,        ARES_EBADSTR, 0,          3  },
    { "00000255",                255,        ARES_SUCCESS, 255,        0  },
    { "12.3",                    255,        ARES_SUCCESS, 12,         2  },
    { "7/8",                     255,        ARES_SUCCESS, 7,          2  },
    { "",                        255,        ARES_EBADSTR, 0,          0  },
    { ".1",                      255,        ARES_EBADSTR, 0,          2  },
    { "x",                       255,        ARES_EBADSTR, 0,          1  },
    { "9",                       8,          ARES_EBADSTR, 0,          1  },
    { "8",                       8,          ARES_SUCCESS, 8,          0  },
    { "0",                       0,          ARES_SUCCESS, 0,          0  },
    { "1",                       0,          ARES_EBADSTR, 0,          1  },
    { "18446744073709551615",    (size_t)-1, ARES_SUCCESS, (size_t)-1, 0  },
    { "18446744073709551616",    (size_t)-1, ARES_EBADSTR, 0,          20 },
    { "99999999999999999999999", (size_t)-1, ARES_EBADSTR, 0,          23 },
  };

  for (const auto &c : cases) {
    if (sizeof(size_t) < 8 && std::string(c.in).size() >= 20) {
      continue;
    }

    ares_buf_t *buf = ares_buf_create();
    size_t      num = 12345;

    EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, c.in));
    EXPECT_EQ(c.status, ares_buf_fetch_num_dec(buf, c.max, &num)) << c.in;
    EXPECT_EQ(c.status == ARES_SUCCESS ? c.num : (size_t)12345, num) << c.in;
    EXPECT_EQ(c.left, ares_buf_len(buf)) << c.in;
    ares_buf_destroy(buf);
  }

  EXPECT_EQ(ARES_EFORMERR, ares_buf_fetch_num_dec(nullptr, 1, nullptr));
}

TEST_F(LibraryTest, BufFetchNumHex)
{
  static const struct {
    const char   *in;
    size_t        max_len;
    ares_status_t status;
    size_t        num;
    size_t        left;  // bytes not consumed
  } cases[] = {
    { "0",        4, ARES_SUCCESS, 0,          0 },
    { "ffff",     4, ARES_SUCCESS, 0xffff,     0 },
    { "AbCd",     4, ARES_SUCCESS, 0xabcd,     0 },
    { "12345",    4, ARES_EBADSTR, 0,          5 },
    { "00000",    4, ARES_EBADSTR, 0,          5 },
    { "db8:1",    4, ARES_SUCCESS, 0xdb8,      2 },
    { "1.2",      4, ARES_SUCCESS, 1,          2 },
    { "fg",       4, ARES_SUCCESS, 0xf,        1 },
    { "",         4, ARES_EBADSTR, 0,          0 },
    { ":1",       4, ARES_EBADSTR, 0,          2 },
    { "0x1",      4, ARES_SUCCESS, 0,          2 },
    { "f",        1, ARES_SUCCESS, 0xf,        0 },
    { "ff",       1, ARES_EBADSTR, 0,          2 },
    { "ffffffff", 8, ARES_SUCCESS, 0xffffffff, 0 },
  };

  for (const auto &c : cases) {
    ares_buf_t *buf = ares_buf_create();
    size_t      num = 12345;

    EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, c.in));
    EXPECT_EQ(c.status, ares_buf_fetch_num_hex(buf, c.max_len, &num)) << c.in;
    EXPECT_EQ(c.status == ARES_SUCCESS ? c.num : (size_t)12345, num) << c.in;
    EXPECT_EQ(c.left, ares_buf_len(buf)) << c.in;
    ares_buf_destroy(buf);
  }

  ares_buf_t *buf = ares_buf_create_const((const unsigned char *)"1", 1);
  size_t      num = 0;
  EXPECT_EQ(ARES_EFORMERR, ares_buf_fetch_num_hex(buf, 0, &num));
  EXPECT_EQ(ARES_EFORMERR,
            ares_buf_fetch_num_hex(buf, sizeof(size_t) * 2 + 1, &num));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_fetch_num_hex(nullptr, 4, nullptr));
  EXPECT_EQ((size_t)1, ares_buf_len(buf));
  ares_buf_destroy(buf);

  // The full width of size_t, and one digit more
  const size_t      width = sizeof(size_t) * 2;
  const std::string full(width, 'f');
  buf = ares_buf_create();
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, full.c_str()));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_fetch_num_hex(buf, width, &num));
  EXPECT_EQ((size_t)-1, num);
  EXPECT_EQ((size_t)0, ares_buf_len(buf));
  EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, (full + "f").c_str()));
  EXPECT_EQ(ARES_EBADSTR, ares_buf_fetch_num_hex(buf, width, &num));
  EXPECT_EQ(width + 1, ares_buf_len(buf));
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, BufParseEmptyDnsBinstr)
{
  const unsigned char wire[] = { 0 };
  unsigned char      *out    = nullptr;
  size_t              len    = 99;
  ares_buf_t         *buf    = ares_buf_create_const(wire, sizeof(wire));
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(ARES_SUCCESS,
            ares_buf_parse_dns_binstr(buf, sizeof(wire), &out, &len));
  ASSERT_NE(nullptr, out);
  EXPECT_EQ(0, out[0]);
  EXPECT_EQ((size_t)0, len);
  EXPECT_EQ((size_t)1, ares_buf_get_position(buf));
  ares_free(out);
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, BufAppendStartOverflow)
{
  const size_t initial_sizes[] = { 0, 1, 31, 32, 100 };
  const size_t requests[]      = { SIZE_MAX, SIZE_MAX - 1 };

  for (size_t initial_size : initial_sizes) {
    ares_buf_t *buf = ares_buf_create();
    std::string expected(initial_size, 'x');
    ASSERT_NE(nullptr, buf);
    ASSERT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, expected.c_str()));

    for (size_t request : requests) {
      size_t         len = request;
      unsigned char *ptr = ares_buf_append_start(buf, &len);
      EXPECT_EQ(nullptr, ptr)
        << "initial_size=" << initial_size << ", request=" << request;
      /* Close the reservation even when testing the unfixed implementation. */
      if (ptr != nullptr) {
        ares_buf_append_finish(buf, 0);
      }
      EXPECT_EQ(initial_size, ares_buf_len(buf));
    }

    /* A rejected reservation must not prevent subsequent ordinary appends. */
    size_t         len = 3;
    unsigned char *ptr = ares_buf_append_start(buf, &len);
    ASSERT_NE(nullptr, ptr);
    ASSERT_GE(len, static_cast<size_t>(3));
    memcpy(ptr, "end", 3);
    ares_buf_append_finish(buf, 3);
    expected += "end";

    size_t               actual_len = 0;
    const unsigned char *actual     = ares_buf_peek(buf, &actual_len);
    ASSERT_NE(nullptr, actual);
    EXPECT_EQ(expected.size(), actual_len);
    EXPECT_EQ(0, memcmp(expected.data(), actual, actual_len));
    ares_buf_destroy(buf);
  }
}

TEST_F(LibraryTest, BufMisuse) {
  EXPECT_EQ(NULL, ares_buf_create_const(NULL, 0));
  ares_buf_reclaim(NULL);
  EXPECT_NE(ARES_SUCCESS, ares_buf_append(NULL, NULL, 55));
  size_t len = 10;
  EXPECT_EQ(NULL, ares_buf_append_start(NULL, &len));
  EXPECT_EQ(NULL, ares_buf_append_start(NULL, NULL));
  ares_buf_append_finish(NULL, 0);
  EXPECT_EQ(NULL, ares_buf_finish_bin(NULL, NULL));
  EXPECT_EQ(NULL, ares_buf_finish_str(NULL, NULL));
  ares_buf_tag(NULL);
  EXPECT_NE(ARES_SUCCESS, ares_buf_tag_rollback(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_buf_tag_clear(NULL));
  EXPECT_EQ(NULL, ares_buf_tag_fetch(NULL, NULL));
  EXPECT_EQ((size_t)0, ares_buf_tag_length(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_buf_tag_fetch_bytes(NULL, NULL, NULL));
  EXPECT_NE(ARES_SUCCESS,
            ares_buf_tag_fetch_string(NULL, NULL, 0, ARES_BUF_CHARSET_ASCII));
  EXPECT_NE(ARES_SUCCESS,
            ares_buf_tag_fetch_strdup(NULL, NULL, ARES_BUF_CHARSET_UTF8));
  EXPECT_NE(ARES_SUCCESS, ares_buf_fetch_bytes_dup(NULL, 0, ARES_FALSE, NULL));
  EXPECT_NE(ARES_SUCCESS,
            ares_buf_fetch_str_dup(NULL, 0, NULL, ARES_BUF_CHARSET_ASCII));
  EXPECT_EQ((size_t)0, ares_buf_consume_whitespace(NULL, ARES_FALSE));
  EXPECT_EQ((size_t)0, ares_buf_consume_nonwhitespace(NULL));
  EXPECT_EQ((size_t)0, ares_buf_consume_line(NULL, ARES_FALSE));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_consume(NULL, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_buf_consume(NULL, 1));
  EXPECT_NE(ARES_SUCCESS, ares_buf_append_codepoint(NULL, 0x41));
  EXPECT_NE(ARES_SUCCESS, ares_buf_fetch_codepoint(NULL, NULL));
  EXPECT_NE(ARES_SUCCESS, ares_buf_len_utf8(NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_buf_isprint(NULL));
  EXPECT_EQ((size_t)0,
            ares_buf_consume_last_charset(NULL, NULL, 0, ARES_FALSE));
  EXPECT_EQ(SIZE_MAX, ares_buf_consume_last_charset(NULL, NULL, 0, ARES_TRUE));
  EXPECT_EQ((size_t)0,
            ares_buf_consume_until_charset(NULL, NULL, 0, ARES_FALSE));
  EXPECT_EQ(SIZE_MAX, ares_buf_consume_until_charset(NULL, NULL, 0, ARES_TRUE));
  EXPECT_EQ((size_t)0, ares_buf_consume_until_seq(NULL, NULL, 0, ARES_FALSE));
  EXPECT_EQ(SIZE_MAX, ares_buf_consume_until_seq(NULL, NULL, 0, ARES_TRUE));
  EXPECT_EQ(ARES_FALSE, ares_buf_begins_with(NULL, NULL, 0));
  EXPECT_EQ(ARES_FALSE, ares_buf_begins_with_ci(NULL, NULL, 0));
  EXPECT_EQ((size_t)0, ares_buf_get_position(NULL));
  EXPECT_NE(ARES_SUCCESS, ares_buf_set_position(NULL, 0));
  EXPECT_NE(ARES_SUCCESS, ares_buf_parse_dns_binstr(NULL, 0, NULL, NULL));
}

TEST_F(LibraryTest, BufConsumeRequiredNotFound)
{
  ares_buf_t *buf = ares_buf_create();
  ASSERT_NE(nullptr, buf);

  EXPECT_EQ(SIZE_MAX, ares_buf_consume_until_charset(
                        buf, (const unsigned char *)":", 1, ARES_TRUE));
  EXPECT_EQ(SIZE_MAX, ares_buf_consume_until_seq(
                        buf, (const unsigned char *)"://", 3, ARES_TRUE));
  EXPECT_EQ((size_t)0, ares_buf_len(buf));
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, HtableAsvpMisuse) {
  EXPECT_EQ(ARES_FALSE, ares_htable_asvp_insert(NULL, ARES_SOCKET_BAD, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_asvp_get(NULL, ARES_SOCKET_BAD, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_asvp_remove(NULL, ARES_SOCKET_BAD));
  EXPECT_EQ((size_t)0, ares_htable_asvp_num_keys(NULL));
}

TEST_F(LibraryTest, HtableStrvpMisuse) {
  EXPECT_EQ(ARES_FALSE, ares_htable_strvp_insert(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_strvp_get(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_strvp_remove(NULL, NULL));
  EXPECT_EQ((size_t)0, ares_htable_strvp_num_keys(NULL));
}

TEST_F(LibraryTest, HtableVpStrMisuse) {
  EXPECT_EQ(ARES_FALSE, ares_htable_vpstr_insert(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_vpstr_get(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_vpstr_remove(NULL, NULL));
  EXPECT_EQ((size_t)0, ares_htable_vpstr_num_keys(NULL));
}

TEST_F(LibraryTest, HtableDictMisuse) {
  EXPECT_EQ(ARES_FALSE, ares_htable_dict_insert(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_dict_get(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_dict_remove(NULL, NULL));
  EXPECT_EQ((size_t)0, ares_htable_dict_num_keys(NULL));
}

TEST_F(LibraryTest, HtableSzvpMisuse) {
  EXPECT_EQ(ARES_FALSE, ares_htable_szvp_insert(NULL, 0, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_szvp_get(NULL, 0, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_szvp_remove(NULL, 0));
  EXPECT_EQ((size_t)0, ares_htable_szvp_num_keys(NULL));
}

TEST_F(LibraryTest, HtableVpvpMisuse) {
  EXPECT_EQ(ARES_FALSE, ares_htable_vpvp_insert(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_vpvp_get(NULL, NULL, NULL));
  EXPECT_EQ(ARES_FALSE, ares_htable_vpvp_remove(NULL, NULL));
  EXPECT_EQ((size_t)0, ares_htable_vpvp_num_keys(NULL));
}

TEST_F(LibraryTest, LlistMisuse) {
  ares_llist_replace_destructor(NULL, NULL);
  EXPECT_EQ(NULL, ares_llist_insert_before(NULL, NULL));
  EXPECT_EQ(NULL, ares_llist_insert_after(NULL, NULL));
  EXPECT_EQ(NULL, ares_llist_node_last(NULL));
  EXPECT_EQ(NULL, ares_llist_node_next(NULL));
  EXPECT_EQ(NULL, ares_llist_node_prev(NULL));
  EXPECT_EQ((size_t)0, ares_llist_len(NULL));
  EXPECT_EQ(NULL, ares_llist_node_parent(NULL));
  EXPECT_EQ(NULL, ares_llist_node_claim(NULL));
  ares_llist_node_replace(NULL, NULL);
}

typedef struct {
  unsigned int id;
  ares_buf_t *buf;
} array_member_t;

static void array_member_init(void *mb, unsigned int id)
{
  array_member_t *m = (array_member_t *)mb;
  m->id             = id;
  m->buf            = ares_buf_create();
  ares_buf_append_be32(m->buf, id);
}

static void array_member_destroy(void *mb)
{
  array_member_t *m = (array_member_t *)mb;
  ares_buf_destroy(m->buf);
}

static int array_sort_cmp(const void *data1, const void *data2)
{
  const array_member_t *m1 = (const array_member_t *)data1;
  const array_member_t *m2 = (const array_member_t *)data2;
  if (m1->id > m2->id)
    return 1;
  if (m1->id < m2->id)
    return -1;
  return 0;
}

static int bsearch_int_cmp(const void *key, const void *member)
{
  int k = *(const int *)key;
  int m = *(const int *)member;
  if (k > m) {
    return 1;
  }
  if (k < m) {
    return -1;
  }
  return 0;
}

TEST_F(LibraryTest, Bsearch)
{
  static const int sorted[] = { -40, -3, 0, 2, 5, 8, 13, 21, 34, 1000 };
  const size_t     cnt      = sizeof(sorted) / sizeof(*sorted);
  size_t           n;
  size_t           i;
  int              key;

  /* Every prefix length, so both odd and even counts and a single member are
   * covered, and every member of each is found at its own position */
  for (n = 0; n <= cnt; n++) {
    for (i = 0; i < n; i++) {
      key = sorted[i];
      EXPECT_EQ(&sorted[i], ares_bsearch(&key, sorted, n, sizeof(*sorted),
                                         bsearch_int_cmp));
    }

    /* Below, between and above the members are not found */
    key = -41;
    EXPECT_EQ(nullptr,
              ares_bsearch(&key, sorted, n, sizeof(*sorted), bsearch_int_cmp));
    key = 1;
    EXPECT_EQ(nullptr,
              ares_bsearch(&key, sorted, n, sizeof(*sorted), bsearch_int_cmp));
    key = 999;
    EXPECT_EQ(nullptr,
              ares_bsearch(&key, sorted, n, sizeof(*sorted), bsearch_int_cmp));
    key = 1001;
    EXPECT_EQ(nullptr,
              ares_bsearch(&key, sorted, n, sizeof(*sorted), bsearch_int_cmp));
  }

  /* Misuse */
  key = 5;
  EXPECT_EQ(nullptr,
            ares_bsearch(NULL, sorted, cnt, sizeof(*sorted), bsearch_int_cmp));
  EXPECT_EQ(nullptr,
            ares_bsearch(&key, NULL, cnt, sizeof(*sorted), bsearch_int_cmp));
  EXPECT_EQ(nullptr, ares_bsearch(&key, sorted, cnt, 0, bsearch_int_cmp));
  EXPECT_EQ(nullptr, ares_bsearch(&key, sorted, cnt, sizeof(*sorted), NULL));
}

TEST_F(LibraryTest, Array) {
  ares_array_t   *a       = NULL;
  array_member_t *m       = NULL;
  array_member_t  mbuf;
  unsigned int    cnt     = 0;
  unsigned int    removed = 0;
  void           *ptr     = NULL;
  size_t          i;

  a = ares_array_create(sizeof(array_member_t), array_member_destroy);
  EXPECT_NE(nullptr, a);

  /* Try to sort with no elements, should break out */
  EXPECT_EQ(ARES_SUCCESS, ares_array_sort(a, array_sort_cmp));

  /* Add 8 elements */
  for ( ; cnt < 8 ; cnt++) {
    EXPECT_EQ(ARES_SUCCESS, ares_array_insert_last(&ptr, a));
    array_member_init(ptr, cnt+1);
  }

  /* Insert at invalid index */
  EXPECT_NE(ARES_SUCCESS, ares_array_insert_at(&ptr, a, 12345678));

  /* Verify count */
  EXPECT_EQ(cnt, ares_array_len(a));

  /* Remove the first 2 elements */
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_first(a));
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_first(a));
  removed += 2;

  /* Verify count */
  EXPECT_EQ(cnt-removed, ares_array_len(a));

  /* Verify id of first element */
  m = (array_member_t *)ares_array_first(a);
  EXPECT_NE(nullptr, m);
  EXPECT_EQ(3, m->id);


  /* Add 100 total elements, this should force a shift of memory at some
   * to make sure moves are working */
  for ( ; cnt < 100 ; cnt++) {
    EXPECT_EQ(ARES_SUCCESS, ares_array_insert_last(&ptr, a));
    array_member_init(ptr, cnt+1);
  }

  /* Verify count */
  EXPECT_EQ(cnt-removed, ares_array_len(a));

  /* Remove 2 from the end */
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_last(a));
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_last(a));
  removed += 2;

  /* Verify count */
  EXPECT_EQ(cnt-removed, ares_array_len(a));

  /* Verify expected id of last member */
  m = (array_member_t *)ares_array_last(a);
  EXPECT_NE(nullptr, m);
  EXPECT_EQ(cnt-2, m->id);

  /* Remove 3 middle members */
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_at(a, ares_array_len(a)/2));
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_at(a, ares_array_len(a)/2));
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_at(a, ares_array_len(a)/2));
  removed += 3;

  /* Verify count */
  EXPECT_EQ(cnt-removed, ares_array_len(a));

  /* Claim a middle member then re-add it at the same position */
  i = ares_array_len(a) / 2;
  EXPECT_EQ(ARES_SUCCESS, ares_array_claim_at(&mbuf, sizeof(mbuf), a, i));
  EXPECT_EQ(ARES_SUCCESS, ares_array_insert_at(&ptr, a, i));
  array_member_init(ptr, mbuf.id);
  array_member_destroy((void *)&mbuf);
  /* Verify count */
  EXPECT_EQ(cnt-removed, ares_array_len(a));

  /* Iterate across the array, make sure each entry is greater than the last and
   * the data in the buffer matches the id in the array */
  unsigned int last_id = 0;
  for (i=0; i<ares_array_len(a); i++) {
    m = (array_member_t *)ares_array_at(a, i);
    EXPECT_NE(nullptr, m);
    EXPECT_GT(m->id, last_id);
    last_id = m->id;

    unsigned int bufval = 0;
    ares_buf_tag(m->buf);
    EXPECT_EQ(ARES_SUCCESS, ares_buf_fetch_be32(m->buf, &bufval));
    ares_buf_tag_rollback(m->buf);
    EXPECT_EQ(bufval, m->id);
  }

  /* add a new element in the middle to the beginning with a high id */
  EXPECT_EQ(ARES_SUCCESS, ares_array_insert_at(&ptr, a, ares_array_len(a)/2));
  array_member_init(ptr, 100000);

  /* Sort the array */
  EXPECT_EQ(ARES_SUCCESS, ares_array_sort(a, array_sort_cmp));

  /* Iterate across the array, make sure each entry is greater than the last and
   * the data in the buffer matches the id in the array */
  last_id = 0;
  for (i=0; i<ares_array_len(a); i++) {
    m = (array_member_t *)ares_array_at(a, i);
    EXPECT_NE(nullptr, m);
    EXPECT_GT(m->id, last_id);
    last_id = m->id;

    unsigned int bufval = 0;
    ares_buf_tag(m->buf);
    EXPECT_EQ(ARES_SUCCESS, ares_buf_fetch_be32(m->buf, &bufval));
    ares_buf_tag_rollback(m->buf);
    EXPECT_EQ(bufval, m->id);
  }

  ares_array_destroy(a);
}

/* Regression: repeatedly claiming the first element drives the internal
 * offset up to the allocation size.  Re-inserting afterwards must still
 * succeed (previously ares_array_insert_at() failed with ARES_EFORMERR
 * because compaction tried to move from an out-of-range source index). */
TEST_F(LibraryTest, ArrayClaimFrontThenReuse) {
  ares_array_t *a = ares_array_create(sizeof(size_t), NULL);
  EXPECT_NE(nullptr, a);

  for (size_t iter = 0; iter < 4; iter++) {
    /* Fill exactly to the minimum allocation (ARES__ARRAY_MIN == 4) so a
     * full front-drain later pushes offset to precisely alloc_cnt. */
    for (size_t i = 0; i < 4; i++) {
      size_t val = iter * 100 + i;
      EXPECT_EQ(ARES_SUCCESS, ares_array_insertdata_last(a, &val));
    }
    EXPECT_EQ((size_t)4, ares_array_len(a));

    /* Drain ALL elements from the front so offset climbs to alloc_cnt (the
     * condition the fix guards); verify copy-out value and FIFO order. */
    for (size_t i = 0; i < 4; i++) {
      size_t out = 0;
      EXPECT_EQ(ARES_SUCCESS, ares_array_claim_at(&out, sizeof(out), a, 0));
      EXPECT_EQ(iter * 100 + i, out);
    }
    EXPECT_EQ((size_t)0, ares_array_len(a));

    /* Array is now empty with offset == alloc_cnt; appending must still
     * work, and the data must be readable back out. */
    size_t *ptr = NULL;
    EXPECT_EQ(ARES_SUCCESS, ares_array_insert_last((void **)&ptr, a));
    EXPECT_NE(nullptr, ptr);
    *ptr = 424242;
    EXPECT_EQ((size_t)424242, *(size_t *)ares_array_at(a, 0));
    EXPECT_EQ(ARES_SUCCESS, ares_array_remove_first(a));
  }

  EXPECT_EQ((size_t)0, ares_array_len(a));
  ares_array_destroy(a);
}

TEST_F(LibraryTest, ArrayStrsplit)
{
  static const char *empty_inputs[] = {
    nullptr,
    "",
    " ",
    ", \t ",
    "\xff\xfe",
    "a\x01b",
    "good.com b\xff"
    "ad.com",
  };
  ares_array_t       *arr = nullptr;
  const char * const *strptr;
  size_t              i;

  EXPECT_EQ(ARES_EFORMERR, ares_array_strsplit("a b", "", &arr));
  EXPECT_EQ(nullptr, arr);
  EXPECT_EQ(ARES_EFORMERR, ares_array_strsplit("a b", nullptr, &arr));
  EXPECT_EQ(ARES_EFORMERR, ares_array_strsplit("a b", " ", nullptr));

  for (i = 0; i < sizeof(empty_inputs) / sizeof(*empty_inputs); i++) {
    SCOPED_TRACE(i);
    arr = nullptr;
    EXPECT_EQ(ARES_SUCCESS, ares_array_strsplit(empty_inputs[i], ", \t", &arr));
    EXPECT_EQ(nullptr, arr);
  }

  /* Empty and case-insensitive duplicate entries are skipped; order is kept. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_array_strsplit("  a, b, A,c,\td, e,,,D,e,e,E", ", \t", &arr));
  ASSERT_NE(nullptr, arr);
  ASSERT_EQ((size_t)5, ares_array_len(arr));
  for (i = 0; i < 5; i++) {
    const char expected[2] = { (char)('a' + i), 0 };

    strptr = (const char * const *)ares_array_at_const(arr, i);
    ASSERT_NE(nullptr, strptr);
    EXPECT_STREQ(expected, *strptr);
    EXPECT_STREQ(expected, ares_array_at_str(arr, i));
  }

  /* Removing a member frees its string */
  EXPECT_EQ(ARES_SUCCESS, ares_array_remove_last(arr));
  EXPECT_EQ((size_t)4, ares_array_len(arr));
  ares_array_destroy(arr);

  /* UTF-8 is permitted */
  EXPECT_EQ(ARES_SUCCESS, ares_array_strsplit(
                            "b\303\274cher.example example.com", " ", &arr));
  ASSERT_NE(nullptr, arr);
  ASSERT_EQ((size_t)2, ares_array_len(arr));
  strptr = (const char * const *)ares_array_at_const(arr, 0);
  EXPECT_STREQ("b\303\274cher.example", *strptr);
  ares_array_destroy(arr);

  for (i = 1; i <= 3; i++) {
    SCOPED_TRACE(i);
    SetAllocFail((int)i);
    arr = nullptr;
    EXPECT_EQ(ARES_ENOMEM, ares_array_strsplit("example.com", ", ", &arr));
    EXPECT_EQ(nullptr, arr);
    ClearFails();
  }
}

TEST_F(LibraryTest, ArrayAppendStr)
{
  ares_array_t *arr     = nullptr;
  char          first[] = "first.example";
  EXPECT_EQ(nullptr, ares_array_at_str(arr, 0));

  /* Fail each allocation while creating the array and copying its first
   * member. An unsuccessful append must leave no member to dispose of. */
  for (int i = 1; i <= 64; i++) {
    SetAllocFail(i);
    ares_status_t status = ares_array_append_str(&arr, first);
    ClearFails();
    if (status == ARES_SUCCESS) {
      break;
    }
    EXPECT_EQ(ARES_ENOMEM, status);
    ASSERT_EQ(nullptr, arr);
  }
  ASSERT_EQ(1U, ares_array_len(arr));
  first[0] = 'X';
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_array_append_str(&arr, "second.example"));
  ClearFails();
  EXPECT_EQ(1U, ares_array_len(arr));
  EXPECT_STREQ("first.example", ares_array_at_str(arr, 0));
  EXPECT_EQ(nullptr, ares_array_at_str(arr, 1));
  EXPECT_EQ(ARES_SUCCESS, ares_array_append_str(&arr, "second.example"));
  EXPECT_STREQ("second.example", ares_array_at_str(arr, 1));
  ares_array_destroy(arr);
}

TEST_F(LibraryTest, HtableVpvp) {
  ares_llist_t       *l = NULL;
  ares_htable_vpvp_t *h = NULL;
  ares_llist_node_t  *n = NULL;
  size_t               i;

#define VPVP_TABLE_SIZE 1000

  l = ares_llist_create(NULL);
  EXPECT_NE((void *)NULL, l);

  h = ares_htable_vpvp_create(NULL, ares_free);
  EXPECT_NE((void *)NULL, h);

  for (i=0; i<VPVP_TABLE_SIZE; i++) {
    void *p = ares_malloc_zero(4);
    EXPECT_NE((void *)NULL, p);
    EXPECT_NE((void *)NULL, ares_llist_insert_last(l, p));
    EXPECT_TRUE(ares_htable_vpvp_insert(h, p, p));
  }

  EXPECT_EQ(VPVP_TABLE_SIZE, ares_llist_len(l));
  EXPECT_EQ(VPVP_TABLE_SIZE, ares_htable_vpvp_num_keys(h));

  n = ares_llist_node_first(l);
  EXPECT_NE((void *)NULL, n);
  while (n != NULL) {
    ares_llist_node_t *next = ares_llist_node_next(n);
    void               *p    = ares_llist_node_val(n);
    EXPECT_NE((void *)NULL, p);
    EXPECT_EQ(p, ares_htable_vpvp_get_direct(h, p));
    EXPECT_TRUE(ares_htable_vpvp_get(h, p, NULL));
    EXPECT_TRUE(ares_htable_vpvp_remove(h, p));
    ares_llist_node_destroy(n);
    n = next;
  }

  EXPECT_EQ(0, ares_llist_len(l));
  EXPECT_EQ(0, ares_htable_vpvp_num_keys(h));

  ares_llist_destroy(l);
  ares_htable_vpvp_destroy(h);
}

TEST_F(LibraryTest, BufSplitStr) {
  ares_buf_t  *buf   = NULL;
  char        **strs  = NULL;
  size_t        nstrs = 0;

  buf = ares_buf_create();
  ares_buf_append_str(buf, "string1\nstring2 string3\t   \nstring4");
  ares_buf_split_str(buf, (const unsigned char *)"\n \t", 2, ARES_BUF_SPLIT_TRIM, 0, &strs, &nstrs);
  ares_buf_destroy(buf);

  EXPECT_EQ(4, nstrs);
  EXPECT_TRUE(ares_streq(strs[0], "string1"));
  EXPECT_TRUE(ares_streq(strs[1], "string2"));
  EXPECT_TRUE(ares_streq(strs[2], "string3"));
  EXPECT_TRUE(ares_streq(strs[3], "string4"));
  ares_free_array(strs, nstrs, ares_free);
}

TEST_F(LibraryTest, BufReplace) {
  ares_buf_t  *buf = NULL;
  size_t       i;
  struct {
    const char *input;
    const char *srch;
    const char *rplc;
    const char *output;
  } tests[] = {
    /* Same size */
    { "nameserver_1.2.3.4\nnameserver_2.3.4.5\n", "_", " ", "nameserver 1.2.3.4\nnameserver 2.3.4.5\n" },
    /* Longer */
    { "nameserver_1.2.3.4\nnameserver_2.3.4.5\n", "_", "|||", "nameserver|||1.2.3.4\nnameserver|||2.3.4.5\n" },
    /* Shorter */
    { "nameserver_1.2.3.4\nnameserver_2.3.4.5\n", "_", "", "nameserver1.2.3.4\nnameserver2.3.4.5\n" }
  };
  char        *str = NULL;

  for (i=0; i<sizeof(tests)/sizeof(*tests); i++) {
    buf = ares_buf_create();
    EXPECT_EQ(ARES_SUCCESS, ares_buf_append_str(buf, tests[i].input));
    EXPECT_EQ(ARES_SUCCESS, ares_buf_replace(buf, (const unsigned char *)tests[i].srch, ares_strlen(tests[i].srch), (const unsigned char *)tests[i].rplc, ares_strlen(tests[i].rplc)));
    str = ares_buf_finish_str(buf, NULL);
    EXPECT_STREQ(str, tests[i].output);
    ares_free(str);
  }
}

typedef struct {
  ares_socket_t s;
} test_htable_asvp_t;

TEST_F(LibraryTest, ZeroLengthRawRrKeepsType) {
  ares_dns_record_t *parsed = NULL;
  ares_dns_rr_t     *rr     = NULL;

  /* Hand-crafted minimal DNS response with a zero-length RAW_RR.
   * Header: id=0x1234, QR=1 RD=1 RA=1, QDCOUNT=1, ANCOUNT=1
   * Question: \x07example\x03com\x00, type A (1), class IN (1)
   * Answer:   \xc0\x0c (name ptr), type=0xFF98 (65432), class IN,
   *           TTL=300, RDLENGTH=0 */
  const unsigned char pkt[] = {
    /* Header */
    0x12, 0x34,  /* ID */
    0x81, 0x80,  /* Flags: QR=1, RD=1, RA=1 */
    0x00, 0x01,  /* QDCOUNT=1 */
    0x00, 0x01,  /* ANCOUNT=1 */
    0x00, 0x00,  /* NSCOUNT=0 */
    0x00, 0x00,  /* ARCOUNT=0 */
    /* Question: example.com, type A, class IN */
    0x07, 'e','x','a','m','p','l','e',
    0x03, 'c','o','m',
    0x00,
    0x00, 0x01,  /* QTYPE=A */
    0x00, 0x01,  /* QCLASS=IN */
    /* Answer RR: example.com (compressed), type 65432, class IN, TTL 300 */
    0xc0, 0x0c,  /* Name pointer */
    0xff, 0x98,  /* TYPE=65432 */
    0x00, 0x01,  /* CLASS=IN */
    0x00, 0x00, 0x01, 0x2c,  /* TTL=300 */
    0x00, 0x00   /* RDLENGTH=0 */
  };

  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_parse(pkt, sizeof(pkt), 0, &parsed));
  EXPECT_EQ(1, ares_dns_record_rr_cnt(parsed, ARES_SECTION_ANSWER));
  rr = ares_dns_record_rr_get(parsed, ARES_SECTION_ANSWER, 0);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
  EXPECT_EQ(65432, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));

  ares_dns_record_destroy(parsed);
}

/* A RAW RR with RDLENGTH 0 is valid on the wire.  The parser leaves its data
 * buffer NULL with a length of 0 rather than allocating a placeholder, and
 * ares_dns_write() used to reject that NULL pointer with ARES_EFORMERR, so
 * the whole message could not be written back out and
 * ares_dns_record_duplicate(), which is a write and a re-parse, returned
 * NULL. */
TEST_F(LibraryTest, ZeroLengthRawRrRoundTrip)
{
  /* Same packet as ZeroLengthRawRrKeepsType. */
  const unsigned char pkt[] = {
    /* Header */
    0x12, 0x34, /* ID */
    0x81, 0x80, /* Flags: QR=1, RD=1, RA=1 */
    0x00, 0x01, /* QDCOUNT=1 */
    0x00, 0x01, /* ANCOUNT=1 */
    0x00, 0x00, /* NSCOUNT=0 */
    0x00, 0x00, /* ARCOUNT=0 */
    /* Question: example.com, type A, class IN */
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00,
    0x01,       /* QTYPE=A */
    0x00, 0x01, /* QCLASS=IN */
    /* Answer RR: example.com (compressed), type 65432, class IN, TTL 300 */
    0xc0, 0x0c,             /* Name pointer */
    0xff, 0x98,             /* TYPE=65432 */
    0x00, 0x01,             /* CLASS=IN */
    0x00, 0x00, 0x01, 0x2c, /* TTL=300 */
    0x00, 0x00              /* RDLENGTH=0 */
  };
  ares_dns_record_t *parsed   = NULL;
  ares_dns_record_t *reparsed = NULL;
  ares_dns_record_t *dnsrec   = NULL;
  ares_dns_record_t *dup      = NULL;
  ares_dns_rr_t     *rr       = NULL;
  unsigned char     *msg      = NULL;
  size_t             msglen   = 0;
  size_t             len      = 1;

  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(pkt, sizeof(pkt), 0, &parsed));
  rr = ares_dns_record_rr_get(parsed, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ(nullptr, ares_dns_rr_get_bin(rr, ARES_RR_RAW_RR_DATA, &len));
  EXPECT_EQ(0U, len);

  /* write -> parse must succeed and reproduce the message byte for byte. */
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(parsed, &msg, &msglen));
  ASSERT_EQ(sizeof(pkt), msglen);
  EXPECT_EQ(0, memcmp(pkt, msg, sizeof(pkt)));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(msg, msglen, 0, &reparsed));
  rr = ares_dns_record_rr_get(reparsed, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
  EXPECT_EQ(65432, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));
  len = 1;
  EXPECT_EQ(nullptr, ares_dns_rr_get_bin(rr, ARES_RR_RAW_RR_DATA, &len));
  EXPECT_EQ(0U, len);

  dup = ares_dns_record_duplicate(parsed);
  ASSERT_NE(nullptr, dup);
  rr = ares_dns_record_rr_get(dup, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
  EXPECT_EQ(65432, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));

  /* A RAW RR built through the API holds the same NULL buffer and 0 length
   * until data is set, so it is written with RDLENGTH 0 too. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_RAW_RR, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_RAW_RR_TYPE, 65432));
  ares_free_string(msg);
  msg    = NULL;
  msglen = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &msg, &msglen));
  /* header (12) + "example.com" (13) + TYPE + CLASS + TTL + RDLENGTH (10) */
  ASSERT_EQ(35U, msglen);
  EXPECT_EQ(0, msg[33]);
  EXPECT_EQ(0, msg[34]);

#ifndef CARES_SYMBOL_HIDING
  /* Only a NULL buffer with a non-zero length stays invalid.  The internal
   * setter is not exported from shared builds with symbol hiding enabled. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_bin_own(rr, ARES_RR_RAW_RR_DATA, NULL, 1));
  ares_free_string(msg);
  msg    = NULL;
  msglen = 0;
  EXPECT_EQ(ARES_EFORMERR, ares_dns_write(dnsrec, &msg, &msglen));
  EXPECT_EQ(nullptr, msg);
  EXPECT_EQ(0U, msglen);
#endif

  ares_dns_record_destroy(dnsrec);
  ares_dns_record_destroy(dup);
  ares_dns_record_destroy(reparsed);
  ares_dns_record_destroy(parsed);
  ares_free_string(msg);
}

TEST_F(LibraryTest, RawRrTypeTostrFromstrRoundtrip) {
  const char         *str;
  ares_dns_rec_type_t qtype = (ares_dns_rec_type_t)0;

  str = ares_dns_rec_type_tostr(ARES_REC_TYPE_RAW_RR);
  EXPECT_NE((const char *)NULL, str);
  EXPECT_TRUE(ares_dns_rec_type_fromstr(&qtype, str));
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, qtype);
}

TEST_F(LibraryTest, DnsAddrToPtr) {
  static const struct {
    int         family;
    const char *addr;
    const char *expect;
  } tests[] = {
    { AF_INET,  "192.0.2.1",       "1.2.0.192.in-addr.arpa"       },
    { AF_INET,  "0.0.0.0",         "0.0.0.0.in-addr.arpa"         },
    { AF_INET,  "255.254.10.9",    "9.10.254.255.in-addr.arpa"    },
    { AF_INET,  "255.255.255.255", "255.255.255.255.in-addr.arpa" },
    { AF_INET6, "::",
      "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."
      "ip6.arpa" },
    // Every byte differs, and every hex digit is used in both positions
    { AF_INET6, "0123:4567:89ab:cdef:fedc:ba98:7654:3210",
      "0.1.2.3.4.5.6.7.8.9.a.b.c.d.e.f.f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0."
      "ip6.arpa" },
    // RFC 3596 2.5 example
    { AF_INET6, "4321:0:1:2:3:4:567:89ab",
      "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4."
      "ip6.arpa" }
  };
  struct ares_addr addr;

  for (const auto &t : tests) {
    memset(&addr, 0, sizeof(addr));
    addr.family = t.family;
    ASSERT_EQ(1, ares_inet_pton(t.family, t.addr, &addr.addr)) << t.addr;
    char *ptr = ares_dns_addr_to_ptr(&addr);
    EXPECT_STREQ(t.expect, ptr) << t.addr;
    ares_free(ptr);
  }

  memset(&addr, 0, sizeof(addr));
  addr.family = AF_UNSPEC;
  EXPECT_EQ(nullptr, ares_dns_addr_to_ptr(&addr));
}

#ifndef CARES_SYMBOL_HIDING
// RFC 1035 5.1: a byte that isn't printable is presented as \DDD, always three
// decimal digits, and that must parse back to the same byte.
TEST_F(LibraryTest, DnsNameEscapeNonPrintable) {
  for (unsigned int c = 0; c < 256; c++) {
    if (c >= 0x20 && c <= 0x7e) {
      continue;
    }

    const unsigned char wire[] = { 3, 'a', (unsigned char)c, 'b', 0 };
    char                expect[16];
    char               *name = NULL;
    ares_buf_t         *buf  = ares_buf_create_const(wire, sizeof(wire));

    ASSERT_NE(nullptr, buf);
    snprintf(expect, sizeof(expect), "a\\%03ub", c);
    EXPECT_EQ(ARES_SUCCESS, ares_dns_name_parse(buf, &name, ARES_FALSE, ARES_FALSE))
      << c;
    EXPECT_STREQ(expect, name);
    ares_buf_destroy(buf);

    if (name == NULL) {
      continue;
    }

    buf = ares_buf_create();
    ASSERT_NE(nullptr, buf);
    EXPECT_EQ(ARES_SUCCESS, ares_dns_name_write(buf, NULL, ARES_FALSE, name));
    size_t               len  = 0;
    const unsigned char *data = ares_buf_peek(buf, &len);
    ASSERT_EQ(sizeof(wire), len) << c;
    EXPECT_EQ(0, memcmp(wire, data, len)) << c;
    ares_buf_destroy(buf);
    ares_free_string(name);
  }
}
#endif /* !CARES_SYMBOL_HIDING */

TEST_F(LibraryTest, BufReplaceNullBuf) {
  EXPECT_EQ(ARES_EFORMERR,
            ares_buf_replace(NULL,
                             (const unsigned char *)"x", 1,
                             (const unsigned char *)"y", 1));
}

TEST_F(LibraryTest, HtableAsvp) {
  ares_llist_t       *l = NULL;
  ares_htable_asvp_t *h = NULL;
  ares_llist_node_t  *n = NULL;
  size_t               i;

#define ASVP_TABLE_SIZE 1000

  l = ares_llist_create(NULL);
  EXPECT_NE((void *)NULL, l);

  h = ares_htable_asvp_create(ares_free);
  EXPECT_NE((void *)NULL, h);

  for (i=0; i<ASVP_TABLE_SIZE; i++) {
    test_htable_asvp_t *a = (test_htable_asvp_t *)ares_malloc_zero(sizeof(*a));
    EXPECT_NE((void *)NULL, a);
    a->s = (ares_socket_t)i+1;
    EXPECT_NE((void *)NULL, ares_llist_insert_last(l, a));
    EXPECT_TRUE(ares_htable_asvp_insert(h, a->s, a));
  }

  EXPECT_EQ(ASVP_TABLE_SIZE, ares_llist_len(l));
  EXPECT_EQ(ASVP_TABLE_SIZE, ares_htable_asvp_num_keys(h));

  n = ares_llist_node_first(l);
  EXPECT_NE((void *)NULL, n);
  while (n != NULL) {
    ares_llist_node_t *next = ares_llist_node_next(n);
    test_htable_asvp_t *a    = (test_htable_asvp_t *)ares_llist_node_val(n);
    EXPECT_NE((void *)NULL, a);
    EXPECT_EQ(a, ares_htable_asvp_get_direct(h, a->s));
    EXPECT_TRUE(ares_htable_asvp_get(h, a->s, NULL));
    EXPECT_TRUE(ares_htable_asvp_remove(h, a->s));
    ares_llist_node_destroy(n);
    n = next;
  }

  EXPECT_EQ(0, ares_llist_len(l));
  EXPECT_EQ(0, ares_htable_asvp_num_keys(h));

  ares_llist_destroy(l);
  ares_htable_asvp_destroy(h);
}


typedef struct {
  size_t s;
} test_htable_szvp_t;

TEST_F(LibraryTest, HtableSzvp) {
  ares_llist_t       *l = NULL;
  ares_htable_szvp_t *h = NULL;
  ares_llist_node_t  *n = NULL;
  size_t               i;

#define SZVP_TABLE_SIZE 1000

  l = ares_llist_create(NULL);
  EXPECT_NE((void *)NULL, l);

  h = ares_htable_szvp_create(ares_free);
  EXPECT_NE((void *)NULL, h);

  for (i=0; i<SZVP_TABLE_SIZE; i++) {
    test_htable_szvp_t *s = (test_htable_szvp_t *)ares_malloc_zero(sizeof(*s));
    EXPECT_NE((void *)NULL, s);
    s->s = i+1;
    EXPECT_NE((void *)NULL, ares_llist_insert_last(l, s));
    EXPECT_TRUE(ares_htable_szvp_insert(h, s->s, s));
  }

  EXPECT_EQ(SZVP_TABLE_SIZE, ares_llist_len(l));
  EXPECT_EQ(SZVP_TABLE_SIZE, ares_htable_szvp_num_keys(h));

  n = ares_llist_node_first(l);
  EXPECT_NE((void *)NULL, n);
  while (n != NULL) {
    ares_llist_node_t *next = ares_llist_node_next(n);
    test_htable_szvp_t *s    = (test_htable_szvp_t *)ares_llist_node_val(n);
    EXPECT_NE((void *)NULL, s);
    EXPECT_EQ(s, ares_htable_szvp_get_direct(h, s->s));
    EXPECT_TRUE(ares_htable_szvp_get(h, s->s, NULL));
    EXPECT_TRUE(ares_htable_szvp_remove(h, s->s));
    ares_llist_node_destroy(n);
    n = next;
  }

  EXPECT_EQ(0, ares_llist_len(l));
  EXPECT_EQ(0, ares_htable_szvp_num_keys(h));

  ares_llist_destroy(l);
  ares_htable_szvp_destroy(h);
}

typedef struct {
  char s[32];
} test_htable_vpstr_t;

TEST_F(LibraryTest, HtableVpstr) {
  ares_llist_t        *l = NULL;
  ares_htable_vpstr_t *h = NULL;
  ares_llist_node_t   *n = NULL;
  size_t                i;

#define VPSTR_TABLE_SIZE 1000

  l = ares_llist_create(ares_free);
  EXPECT_NE((void *)NULL, l);

  h = ares_htable_vpstr_create();
  EXPECT_NE((void *)NULL, h);

  for (i=0; i<VPSTR_TABLE_SIZE; i++) {
    test_htable_vpstr_t *s = (test_htable_vpstr_t *)ares_malloc_zero(sizeof(*s));
    EXPECT_NE((void *)NULL, s);
    snprintf(s->s, sizeof(s->s), "%d", (int)i);
    EXPECT_NE((void *)NULL, ares_llist_insert_last(l, s));
    EXPECT_TRUE(ares_htable_vpstr_insert(h, s, s->s));
  }

  EXPECT_EQ(VPSTR_TABLE_SIZE, ares_llist_len(l));
  EXPECT_EQ(VPSTR_TABLE_SIZE, ares_htable_vpstr_num_keys(h));

  n = ares_llist_node_first(l);
  EXPECT_NE((void *)NULL, n);
  while (n != NULL) {
    ares_llist_node_t *next = ares_llist_node_next(n);
    test_htable_vpstr_t *s   = (test_htable_vpstr_t *)ares_llist_node_val(n);
    EXPECT_NE((void *)NULL, s);
    EXPECT_STREQ(s->s, ares_htable_vpstr_get_direct(h, s));
    EXPECT_TRUE(ares_htable_vpstr_get(h, s, NULL));
    EXPECT_TRUE(ares_htable_vpstr_remove(h, s));
    ares_llist_node_destroy(n);
    n = next;
  }

  EXPECT_EQ(0, ares_llist_len(l));
  EXPECT_EQ(0, ares_htable_vpstr_num_keys(h));

  ares_llist_destroy(l);
  ares_htable_vpstr_destroy(h);
}


typedef struct {
  char s[32];
} test_htable_strvp_t;

TEST_F(LibraryTest, HtableStrvp) {
  ares_llist_t        *l = NULL;
  ares_htable_strvp_t *h = NULL;
  ares_llist_node_t   *n = NULL;
  size_t                i;

#define STRVP_TABLE_SIZE 1000

  l = ares_llist_create(NULL);
  EXPECT_NE((void *)NULL, l);

  h = ares_htable_strvp_create(ares_free);
  EXPECT_NE((void *)NULL, h);

  for (i=0; i<STRVP_TABLE_SIZE; i++) {
    test_htable_strvp_t *s = (test_htable_strvp_t *)ares_malloc_zero(sizeof(*s));
    EXPECT_NE((void *)NULL, s);
    snprintf(s->s, sizeof(s->s), "%d", (int)i);
    EXPECT_NE((void *)NULL, ares_llist_insert_last(l, s));
    EXPECT_TRUE(ares_htable_strvp_insert(h, s->s, s));
  }

  EXPECT_EQ(STRVP_TABLE_SIZE, ares_llist_len(l));
  EXPECT_EQ(STRVP_TABLE_SIZE, ares_htable_strvp_num_keys(h));

  n = ares_llist_node_first(l);
  EXPECT_NE((void *)NULL, n);
  while (n != NULL) {
    ares_llist_node_t *next = ares_llist_node_next(n);
    test_htable_strvp_t *s   = (test_htable_strvp_t *)ares_llist_node_val(n);
    EXPECT_NE((void *)NULL, s);
    EXPECT_EQ(s, ares_htable_strvp_get_direct(h, s->s));
    EXPECT_TRUE(ares_htable_strvp_get(h, s->s, NULL));
    EXPECT_TRUE(ares_htable_strvp_remove(h, s->s));
    ares_llist_node_destroy(n);
    n = next;
  }

  EXPECT_EQ(0, ares_llist_len(l));
  EXPECT_EQ(0, ares_htable_strvp_num_keys(h));

  ares_llist_destroy(l);
  ares_htable_strvp_destroy(h);
}

TEST_F(LibraryTest, HtableDict) {
  ares_htable_dict_t  *h = NULL;
  size_t               i;
  char               **keys;
  size_t               nkeys;

#define DICT_TABLE_SIZE 1000

  h = ares_htable_dict_create();
  EXPECT_NE((void *)NULL, h);

  for (i=0; i<DICT_TABLE_SIZE; i++) {
    char key[32];
    char val[32];
    snprintf(key, sizeof(key), "%d", (int)i);
    snprintf(val, sizeof(val), "val%d", (int)i);
    EXPECT_TRUE(ares_htable_dict_insert(h, key, val));
  }

  EXPECT_EQ(DICT_TABLE_SIZE, ares_htable_dict_num_keys(h));

  keys = ares_htable_dict_keys(h, &nkeys);
  for (i=0; i<nkeys; i++) {
    char val[32];
    snprintf(val, sizeof(val), "val%s", keys[i]);
    EXPECT_STREQ(val, ares_htable_dict_get_direct(h, keys[i]));
    EXPECT_TRUE(ares_htable_dict_get(h, keys[i], NULL));
    EXPECT_TRUE(ares_htable_dict_remove(h, keys[i]));
  }
  ares_free_array(keys, nkeys, ares_free);

  EXPECT_EQ(0, ares_htable_dict_num_keys(h));

  ares_htable_dict_destroy(h);
}

TEST_F(LibraryTest, HtableDictKeysArray)
{
  ares_htable_dict_t *h    = nullptr;
  ares_array_t       *keys = nullptr;
  size_t              nkeys;
  size_t              i;

  EXPECT_EQ(nullptr, ares_htable_dict_keys_array(nullptr));

  h = ares_htable_dict_create();
  ASSERT_NE(nullptr, h);

  EXPECT_EQ(nullptr, ares_htable_dict_keys_array(h));
  nkeys = 99;
  EXPECT_EQ(nullptr, ares_htable_dict_keys(h, &nkeys));
  EXPECT_EQ((size_t)0, nkeys);

  EXPECT_TRUE(ares_htable_dict_insert(h, "Alpha", "1"));
  EXPECT_TRUE(ares_htable_dict_insert(h, "Beta", "2"));
  EXPECT_TRUE(ares_htable_dict_insert(h, "Gamma", "3"));

  keys = ares_htable_dict_keys_array(h);
  ASSERT_NE(nullptr, keys);
  EXPECT_EQ((size_t)3, ares_array_len(keys));

  for (i = 0; i < ares_array_len(keys); i++) {
    const char **keyptr = static_cast<const char **>(ares_array_at(keys, i));
    ASSERT_NE(nullptr, keyptr);
    EXPECT_TRUE(ares_htable_dict_get(h, *keyptr, nullptr));
  }
  ares_array_destroy(keys);
  keys = nullptr;

  /* Allocation failure handling */
  for (int fail = 1; fail <= 16; fail++) {
    SCOPED_TRACE(fail);
    SetAllocFail(fail);
    keys = ares_htable_dict_keys_array(h);
    ClearFails();
    if (keys != nullptr) {
      EXPECT_EQ((size_t)3, ares_array_len(keys));
      ares_array_destroy(keys);
      break;
    }
  }

  ares_htable_dict_destroy(h);
}

TEST_F(DefaultChannelTest, SaveInvalidChannel) {
  ares_slist_t *saved = channel_->servers;
  channel_->servers = NULL;
  struct ares_options opts;
  int optmask = 0x1234;
  EXPECT_EQ(ARES_ENODATA, ares_save_options(channel_, &opts, &optmask));
  EXPECT_EQ(0, optmask);
  channel_->servers = saved;
}

// Need to put this in own function due to nested lambda bug
// in VS2013. (C2888)
static int configure_socket(ares_socket_t s) {
  // transposed from ares-process, simplified non-block setter.
#if defined(USE_BLOCKING_SOCKETS)
  return 0; /* returns success */
#elif defined(HAVE_FCNTL_O_NONBLOCK)
  /* most recent unix versions */
  int flags;
  flags = fcntl(s, F_GETFL, 0);
  return fcntl(s, F_SETFL, flags | O_NONBLOCK);
#elif defined(HAVE_IOCTL_FIONBIO)
  /* older unix versions */
  int flags = 1;
  return ioctl(s, FIONBIO, &flags);
#elif defined(HAVE_IOCTLSOCKET_FIONBIO)
#ifdef WATT32
  char flags = 1;
#else
  /* Windows */
  unsigned long flags = 1UL;
#endif
  return ioctlsocket(s, (long)FIONBIO, &flags);
#elif defined(HAVE_IOCTLSOCKET_CAMEL_FIONBIO)
  /* Amiga */
  long flags = 1L;
  return IoctlSocket(s, FIONBIO, flags);
#elif defined(HAVE_SETSOCKOPT_SO_NONBLOCK)
  /* BeOS */
  long b = 1L;
  return setsockopt(s, SOL_SOCKET, SO_NONBLOCK, &b, sizeof(b));
#else
#  error "no non-blocking method was found/used/set"
#endif
}

// TODO: This should not really be in this file, but we need ares config
// flags, and here they are available.
const struct ares_socket_functions VirtualizeIO::default_functions = {
  [](int af, int type, int protocol, void *) -> ares_socket_t {
    auto s = ::socket(af, type, protocol);
    if (s == ARES_SOCKET_BAD) {
      return s;
    }
    if (configure_socket(s) != 0) {
      sclose(s);
      return ares_socket_t(-1);
    }
    return s;
  },
  NULL,
  NULL,
  NULL,
  NULL
};


#ifndef CARES_SYMBOL_HIDING
/* ---------------------------------------------------------------------------
 * EBCDIC helpers unit tests (pure logic, no PASE dependency)
 * -------------------------------------------------------------------------*/

/* Spot-check the DNS/hostname charset slots in the EBCDIC->ASCII table
 * that are critical for correct parsing of QtocRtvTCPA output. */
TEST_F(LibraryTest, EbcdicTableDnsCharset) {
  /* Letters a-z (0x81-0x89, 0x91-0x99, 0xA2-0xA9) */
  EXPECT_EQ('a', ares_ebcdic_to_ascii_table[0x81]);
  EXPECT_EQ('i', ares_ebcdic_to_ascii_table[0x89]);
  EXPECT_EQ('j', ares_ebcdic_to_ascii_table[0x91]);
  EXPECT_EQ('r', ares_ebcdic_to_ascii_table[0x99]);
  EXPECT_EQ('s', ares_ebcdic_to_ascii_table[0xA2]);
  EXPECT_EQ('z', ares_ebcdic_to_ascii_table[0xA9]);
  /* Letters A-Z */
  EXPECT_EQ('A', ares_ebcdic_to_ascii_table[0xC1]);
  EXPECT_EQ('I', ares_ebcdic_to_ascii_table[0xC9]);
  EXPECT_EQ('J', ares_ebcdic_to_ascii_table[0xD1]);
  EXPECT_EQ('R', ares_ebcdic_to_ascii_table[0xD9]);
  EXPECT_EQ('S', ares_ebcdic_to_ascii_table[0xE2]);
  EXPECT_EQ('Z', ares_ebcdic_to_ascii_table[0xE9]);
  /* Digits 0-9 */
  EXPECT_EQ('0', ares_ebcdic_to_ascii_table[0xF0]);
  EXPECT_EQ('9', ares_ebcdic_to_ascii_table[0xF9]);
  /* Punctuation used in DNS hostnames and the search-list splitter */
  EXPECT_EQ(' ', ares_ebcdic_to_ascii_table[0x40]); /* space */
  EXPECT_EQ('.', ares_ebcdic_to_ascii_table[0x4B]); /* period */
  EXPECT_EQ('-', ares_ebcdic_to_ascii_table[0x60]); /* hyphen */
  EXPECT_EQ(',', ares_ebcdic_to_ascii_table[0x6B]); /* comma */
  EXPECT_EQ('_', ares_ebcdic_to_ascii_table[0x6D]); /* underscore */
}

/* Stands in for confstr(), which writes what fits, always NULL terminated, and
 * returns the size of the whole string with its terminator, or 0 if there is no
 * such string. */
static std::string confstr_value;
static size_t      confstr_grow;
static int         confstr_calls;

static size_t fake_confstr(int name, char *buf, size_t len)
{
  size_t n;

  confstr_calls++;
  if (name != 1) {
    return 0;
  }
  if (confstr_calls > 1) {
    confstr_value.append(confstr_grow, 'x');
  }
  if (len != 0) {
    n = confstr_value.size() < len ? confstr_value.size() : len - 1;
    memcpy(buf, confstr_value.data(), n);
    buf[n] = 0;
  }
  return confstr_value.size() + 1;
}

class ConfstrTest : public LibraryTest {
public:
  ConfstrTest()
  {
    confstr_value.clear();
    confstr_grow  = 0;
    confstr_calls = 0;
  }

  ares_status_t Read(int name, std::string *out)
  {
    size_t               len = 0;
    ares_buf_t          *buf = ares_buf_create();
    ares_status_t        status;
    const unsigned char *data;

    confstr_calls = 0;
    status        = ares_sysconfig_append_confstr(buf, name, fake_confstr);
    data          = ares_buf_peek(buf, &len);
    out->clear();
    if (data != nullptr) {
      out->assign((const char *)data, len);
    }
    ares_buf_destroy(buf);
    return status;
  }
};

TEST_F(ConfstrTest, WholeString)
{
  std::string out;
  bool        twice = false;
  size_t      i;

  /* Every length around the size of the first read */
  for (i = 0; i < 5000; i++) {
    ASSERT_EQ(ARES_SUCCESS, Read(1, &out)) << i;
    ASSERT_EQ(confstr_value, out) << i;
    ASSERT_LE(confstr_calls, 2) << i;
    twice = twice || confstr_calls == 2;
    confstr_value.push_back((char)('a' + (i % 26)));
  }
  EXPECT_TRUE(twice);
}

TEST_F(ConfstrTest, NotSet)
{
  std::string out;

  confstr_value = "nameserver_10.0.0.1";
  EXPECT_EQ(ARES_SUCCESS, Read(2, &out));
  EXPECT_EQ("", out);
  EXPECT_EQ(1, confstr_calls);
}

/* It was changed between the two reads */
TEST_F(ConfstrTest, Changed)
{
  std::string out;

  /* Still fits */
  confstr_value.assign(5000, 'a');
  confstr_grow = 1;
  EXPECT_EQ(ARES_SUCCESS, Read(1, &out));
  EXPECT_EQ(confstr_value, out);

  /* Part of it is not used */
  confstr_value.assign(5000, 'a');
  confstr_grow = 100000;
  EXPECT_EQ(ARES_SUCCESS, Read(1, &out));
  EXPECT_EQ("", out);
  EXPECT_EQ(2, confstr_calls);
}

TEST_F(ConfstrTest, AllocFail)
{
  std::string out;
  int         i;

  confstr_value.assign(5000, 'a');
  /* 1 is the buffer itself, then the first read and the second */
  for (i = 2; i <= 3; i++) {
    ClearFails();
    SetAllocFail(i);
    EXPECT_EQ(ARES_ENOMEM, Read(1, &out)) << i;
    EXPECT_EQ("", out) << i;
    EXPECT_EQ(i - 2, confstr_calls) << i;
  }
  ClearFails();
  EXPECT_EQ(ARES_SUCCESS, Read(1, &out));
  EXPECT_EQ(confstr_value, out);
}

/* Test ares_ebcdic_to_ascii_str: single domain, no trailing padding */
TEST_F(LibraryTest, EbcdicToAsciiStrSingleDomain) {
  /* "corp.example.com" in CCSID 37 EBCDIC */
  const char ebcdic[] = {
    '\x83', '\x96', '\x99', '\x97', '\x4b',  /* c o r p . */
    '\x85', '\xa7', '\x81', '\x94', '\x97',  /* e x a m p */
    '\x93', '\x85', '\x4b',                  /* l e .     */
    '\x83', '\x96', '\x94',                  /* c o m     */
    '\0'
  };
  char out[32];
  ares_ebcdic_to_ascii_str(ebcdic, sizeof(ebcdic) - 1, out);
  EXPECT_STREQ("corp.example.com", out);
}

/* Test ares_ebcdic_to_ascii_str: stops at embedded NUL */
TEST_F(LibraryTest, EbcdicToAsciiStrStopsAtNul) {
  /* "ab\0cd" -- should produce "ab" */
  const char ebcdic[] = { '\x81', '\x82', '\0', '\x83', '\x84' };
  char out[10];
  ares_ebcdic_to_ascii_str(ebcdic, sizeof(ebcdic), out);
  EXPECT_STREQ("ab", out);
}

/* Convert a whole EBCDIC, space-separated, blank-padded search_list field and
 * split it, exactly as ares_init_sysconfig_pase() does.  Exercises the table's
 * 0x40 -> ' ' mapping and the whole-field (non-truncating) conversion. */
TEST_F(LibraryTest, EbcdicSearchListSplit) {
  /* "corp.example.com eng.example.com" in CCSID 37, blank(0x40)-padded */
  const char ebcdic_field[48] = {
    '\x83', '\x96', '\x99', '\x97', '\x4b', '\x85', '\xa7', '\x81',
    '\x94', '\x97', '\x93', '\x85', '\x4b', '\x83', '\x96', '\x94',
    '\x40', '\x85', '\x95', '\x87', '\x4b', '\x85', '\xa7', '\x81',
    '\x94', '\x97', '\x93', '\x85', '\x4b', '\x83', '\x96', '\x94',
    '\x40', '\x40', '\x40', '\x40', '\x40', '\x40', '\x40', '\x40',
    '\x40', '\x40', '\x40', '\x40', '\x40', '\x40', '\x40', '\x40'
  };
  char   ascii[sizeof(ebcdic_field) + 1];
  ares_array_t *parts = nullptr;

  ares_ebcdic_to_ascii_str(ebcdic_field, sizeof(ebcdic_field), ascii);
  EXPECT_STREQ("corp.example.com eng.example.com                ", ascii);

  EXPECT_EQ(ARES_SUCCESS, ares_array_strsplit(ascii, ", ", &parts));
  ASSERT_NE(nullptr, parts);
  ASSERT_EQ((size_t)2, ares_array_len(parts));
  EXPECT_STREQ("corp.example.com", ares_array_at_str(parts, 0));
  EXPECT_STREQ("eng.example.com", ares_array_at_str(parts, 1));
  ares_array_destroy(parts);
}

/* An all-blank (EBCDIC 0x40) search_list field must yield no domains. */
TEST_F(LibraryTest, EbcdicSearchListAllBlanks) {
  char   ebcdic_field[16];
  char   ascii[sizeof(ebcdic_field) + 1];
  ares_array_t *parts = nullptr;

  memset(ebcdic_field, 0x40, sizeof(ebcdic_field));
  ares_ebcdic_to_ascii_str(ebcdic_field, sizeof(ebcdic_field), ascii);
  EXPECT_STREQ("                ", ascii);

  EXPECT_EQ(ARES_SUCCESS, ares_array_strsplit(ascii, ", ", &parts));
  EXPECT_EQ(nullptr, parts);
}

/* A response of the IBM i QtocRtvTCPA API, format TCPA1400: a 24 byte header,
 * a gap, 616 bytes of settings, and the list of servers. */
class PaseResponse {
public:
  static const size_t kInfo  = 40; /* larger than the header on purpose */
  static const size_t kList  = kInfo + 616;
  static const size_t kEntry = 68;

  PaseResponse() : data_(kList + 3 * kEntry, 0)
  {
    SetInt(12, (int)kInfo);
    SetInt(kInfo + 0, (int)kList);
    SetInt(kInfo + 4, 2);
    SetInt(kInfo + 8, (int)kEntry);
    memset(&data_[kInfo + 356], 0x40, 256); /* blank search list */
    SetServer(0, 1, "192.0.2.1");
    SetServer(1, 2, "2001:db8::1");
    SetServer(2, 1, "192.0.2.3");
  }

  void SetInt(size_t offset, int val)
  {
    memcpy(&data_[offset], &val, sizeof(val));
  }

  void SetServer(size_t idx, int version, const char *ip)
  {
    size_t offset = kList + idx * kEntry;
    SetInt(offset, version);
    EXPECT_EQ(1, ares_inet_pton(version == 1 ? AF_INET : AF_INET6, ip,
                                &data_[offset + 52]));
  }

  void Truncate(size_t len)
  {
    data_.resize(len);
    data_.shrink_to_fit();
  }

  ares_status_t Run(const ares_channel_t *channel, ares_sysconfig_t *sysconfig)
  {
    ares_status_t status = ARES_ENOMEM;
    ares_buf_t   *buf    = ares_buf_create_const(data_.data(), data_.size());

    memset(sysconfig, 0, sizeof(*sysconfig));
    if (buf != NULL) {
      status = ares_sysconfig_pase_parse(channel, sysconfig, buf);
    }
    ares_buf_destroy(buf);
    return status;
  }

  /* Returns the servers as text, in order */
  std::string Parse(ares_channel_t *channel, ares_status_t *status,
                    ares_sysconfig_t *sysconfig)
  {
    std::string out;

    *status = Run(channel, sysconfig);
    if (ares_llist_len(sysconfig->sconfig) != 0) {
      ares_channel_lock(channel);
      EXPECT_EQ(ARES_SUCCESS,
                ares_servers_update(channel, sysconfig->sconfig, ARES_FALSE));
      ares_channel_unlock(channel);
      char *csv = ares_get_servers_csv(channel);
      out       = csv;
      ares_free_string(csv);
    }
    return out;
  }

  static void Free(ares_sysconfig_t *sysconfig)
  {
    ares_llist_destroy(sysconfig->sconfig);
    ares_array_destroy(sysconfig->domains);
    ares_free(sysconfig->lookups);
    memset(sysconfig, 0, sizeof(*sysconfig));
  }

private:
  std::vector<unsigned char> data_;
};

TEST_F(DefaultChannelTest, SysConfigPaseParse)
{
  PaseResponse     resp;
  ares_status_t    status;
  ares_sysconfig_t sysconfig;

  resp.SetInt(PaseResponse::kInfo + 12, 2);           /* TCP */
  resp.SetInt(PaseResponse::kInfo + 16, 2);           /* retries */
  resp.SetInt(PaseResponse::kInfo + 20, 5);           /* seconds */
  resp.SetInt(PaseResponse::kInfo + 24, 1);           /* local files first */
  resp.SetInt(PaseResponse::kInfo + 28, 2);           /* rotate */
  resp.SetInt(PaseResponse::kInfo + 32, 5353);
  resp.SetInt(PaseResponse::kInfo + 100, 0x81818181); /* domain "aaaa" */

  EXPECT_EQ("192.0.2.1:5353,[2001:db8::1]:5353",
            resp.Parse(channel_, &status, &sysconfig));
  EXPECT_EQ(ARES_SUCCESS, status);
  EXPECT_EQ(ARES_TRUE, sysconfig.usevc);
  EXPECT_EQ(ARES_TRUE, sysconfig.rotate);
  EXPECT_EQ((size_t)3, sysconfig.tries);
  EXPECT_EQ((size_t)5000, sysconfig.timeout_ms);
  EXPECT_STREQ("fb", sysconfig.lookups);
  ASSERT_EQ((size_t)1, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("aaaa", ares_array_at_str(sysconfig.domains, 0));
  PaseResponse::Free(&sysconfig);
}

TEST_F(DefaultChannelTest, SysConfigPaseParseSearchList)
{
  PaseResponse     resp;
  ares_status_t    status;
  ares_sysconfig_t sysconfig;

  resp.SetInt(PaseResponse::kInfo + 24, 2);           /* remote DNS first */
  resp.SetInt(PaseResponse::kInfo + 100, 0x81818181); /* domain, not used */
  resp.SetInt(PaseResponse::kInfo + 356, 0x82828282); /* search "bbbb" */
  resp.SetInt(PaseResponse::kInfo + 608, 0x83838383); /* its last 4 bytes */

  resp.Parse(channel_, &status, &sysconfig);
  EXPECT_EQ(ARES_SUCCESS, status);
  EXPECT_EQ(ARES_FALSE, sysconfig.usevc);
  EXPECT_EQ(ARES_FALSE, sysconfig.rotate);
  EXPECT_EQ((size_t)1, sysconfig.tries);
  EXPECT_EQ((size_t)0, sysconfig.timeout_ms);
  EXPECT_STREQ("bf", sysconfig.lookups);
  ASSERT_EQ((size_t)2, ares_array_len(sysconfig.domains));
  EXPECT_STREQ("bbbb", ares_array_at_str(sysconfig.domains, 0));
  EXPECT_STREQ("cccc", ares_array_at_str(sysconfig.domains, 1));
  PaseResponse::Free(&sysconfig);
}

/* Port 53 is the default, which the port of the channel can replace */
TEST_F(DefaultChannelTest, SysConfigPaseParseDefaultPort)
{
  PaseResponse     resp;
  ares_status_t    status;
  ares_sysconfig_t sysconfig;

  channel_->udp_port = 5454;
  channel_->tcp_port = 5454;
  resp.SetInt(PaseResponse::kInfo + 32, 53);
  EXPECT_EQ("192.0.2.1:5454,[2001:db8::1]:5454",
            resp.Parse(channel_, &status, &sysconfig));
  EXPECT_EQ(ARES_SUCCESS, status);
  PaseResponse::Free(&sysconfig);
}

/* Fail each allocation in turn.  The result is ARES_ENOMEM, or the complete
 * configuration when the second way to parse a server succeeds. */
TEST_F(DefaultChannelTest, SysConfigPaseParseAllocFail)
{
  for (int order = 1; order <= 2; order++) {
    PaseResponse     resp;
    ares_sysconfig_t sysconfig;
    ares_status_t    status = ARES_ENOMEM;
    size_t           failed = 0;

    resp.SetInt(PaseResponse::kInfo + 24, order);
    /* "aaaa", once as the domain and once as the search list */
    resp.SetInt(PaseResponse::kInfo + (order == 1 ? 100 : 356), 0x81818181);

    for (int i = 1; i <= 64; i++) {
      ClearFails();
      SetAllocFail(i);
      status = resp.Run(channel_, &sysconfig);
      if (status == ARES_SUCCESS) {
        EXPECT_STREQ(order == 1 ? "fb" : "bf", sysconfig.lookups) << i;
        EXPECT_EQ((size_t)1, ares_array_len(sysconfig.domains)) << i;
        EXPECT_EQ((size_t)2, ares_llist_len(sysconfig.sconfig)) << i;
      } else {
        EXPECT_EQ(ARES_ENOMEM, status) << i;
        failed++;
      }
      PaseResponse::Free(&sysconfig);
    }
    ClearFails();
    /* There are fewer than 64 allocations */
    EXPECT_EQ(ARES_SUCCESS, status);
    EXPECT_GT(failed, (size_t)5);
  }
}

/* Offsets that don't fit in the response are not followed. */
TEST_F(DefaultChannelTest, SysConfigPaseParseBadOffsets)
{
  ares_status_t    status;
  ares_sysconfig_t sysconfig;

  /* Settings outside of the response, or cut off by its end */
  for (int offset : { -1, -40, INT_MIN, INT_MAX, 245, 860, 861 }) {
    PaseResponse resp;
    resp.SetInt(12, offset);
    EXPECT_EQ("", resp.Parse(channel_, &status, &sysconfig)) << offset;
    EXPECT_EQ(ARES_EBADRESP, status) << offset;
    EXPECT_EQ((size_t)0, sysconfig.tries) << offset;
    PaseResponse::Free(&sysconfig);
  }

  /* An entry that starts right before the response ends inside of it */
  for (int offset :
       { -1, -16, -67, -68, -69, INT_MIN, INT_MAX, 793, 860, 861 }) {
    PaseResponse resp;
    resp.SetInt(PaseResponse::kInfo, offset);
    EXPECT_EQ("", resp.Parse(channel_, &status, &sysconfig)) << offset;
    EXPECT_EQ(ARES_SUCCESS, status) << offset;
    PaseResponse::Free(&sysconfig);
  }

  /* More servers than there is room for: the ones that fit are read */
  {
    PaseResponse resp;
    resp.SetInt(PaseResponse::kInfo + 4, INT_MAX);
    EXPECT_EQ("192.0.2.1:53,[2001:db8::1]:53,192.0.2.3:53",
              resp.Parse(channel_, &status, &sysconfig));
    PaseResponse::Free(&sysconfig);
    resp.Truncate(PaseResponse::kList + 3 * PaseResponse::kEntry - 1);
    EXPECT_EQ("192.0.2.1:53,[2001:db8::1]:53",
              resp.Parse(channel_, &status, &sysconfig));
    PaseResponse::Free(&sysconfig);
  }

  /* Entries shorter than their structure */
  {
    PaseResponse resp;
    resp.SetInt(PaseResponse::kInfo + 8, (int)PaseResponse::kEntry - 1);
    EXPECT_EQ("", resp.Parse(channel_, &status, &sysconfig));
    EXPECT_EQ(ARES_EBADRESP, status);
    PaseResponse::Free(&sysconfig);
  }

  /* No room for the header, and none for the settings */
  for (size_t len : { (size_t)1, (size_t)23, PaseResponse::kList - 1 }) {
    PaseResponse resp;
    resp.Truncate(len);
    EXPECT_EQ("", resp.Parse(channel_, &status, &sysconfig)) << len;
    EXPECT_EQ(ARES_EBADRESP, status) << len;
    PaseResponse::Free(&sysconfig);
  }
}
#endif /* !CARES_SYMBOL_HIDING */

#ifndef CARES_SYMBOL_HIDING
/* ares_sortaddrinfo() learns the source address for each destination by
 * connecting a UDP socket to it and calling getsockname().  These socket
 * functions answer from a table instead, so the RFC 6724 ordering can be
 * tested without depending on the addresses and routes of the test host. */
struct SortAddrinfoSockets {
  /* destination -> source address, both in presentation format */
  std::map<std::string, std::string>   src;
  /* destinations for which connect() fails */
  std::set<std::string>                unreachable;
  /* destinations for which getsockname() fails */
  std::set<std::string>                fatal;
  /* destination each open socket is connected to */
  std::map<ares_socket_t, std::string> connected;
  ares_socket_t                        next_sock = 1000;
};

static std::string SortAddrinfoAddrStr(const struct sockaddr *sa)
{
  char buf[INET6_ADDRSTRLEN] = "";

  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *sin =
      (const struct sockaddr_in *)(const void *)sa;
    ares_inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
  } else {
    const struct sockaddr_in6 *sin6 =
      (const struct sockaddr_in6 *)(const void *)sa;
    ares_inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
  }
  return buf;
}

static void SortAddrinfoFillAddr(const std::string &addr, struct sockaddr *sa,
                                 ares_socklen_t *len)
{
  if (addr.find(':') == std::string::npos) {
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    EXPECT_EQ(1, ares_inet_pton(AF_INET, addr.c_str(), &sin.sin_addr));
    memcpy(sa, &sin, sizeof(sin));
    *len = (ares_socklen_t)sizeof(sin);
  } else {
    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    EXPECT_EQ(1, ares_inet_pton(AF_INET6, addr.c_str(), &sin6.sin6_addr));
    memcpy(sa, &sin6, sizeof(sin6));
    *len = (ares_socklen_t)sizeof(sin6);
  }
}

static ares_socket_t SortAddrinfoSocket(int domain, int type, int protocol,
                                        void *user_data)
{
  SortAddrinfoSockets *socks = (SortAddrinfoSockets *)user_data;
  (void)domain;
  (void)type;
  (void)protocol;
  return socks->next_sock++;
}

static int SortAddrinfoClose(ares_socket_t sock, void *user_data)
{
  SortAddrinfoSockets *socks = (SortAddrinfoSockets *)user_data;
  socks->connected.erase(sock);
  return 0;
}

static int SortAddrinfoConnect(ares_socket_t          sock,
                               const struct sockaddr *address,
                               ares_socklen_t address_len, unsigned int flags,
                               void *user_data)
{
  SortAddrinfoSockets *socks = (SortAddrinfoSockets *)user_data;
  std::string          dest  = SortAddrinfoAddrStr(address);
  (void)address_len;
  (void)flags;

  if (socks->unreachable.count(dest)) {
#  ifdef _WIN32
    WSASetLastError(WSAENETUNREACH);
#  else
    errno = ENETUNREACH;
#  endif
    return -1;
  }
  socks->connected[sock] = dest;
  return 0;
}

static int SortAddrinfoGetsockname(ares_socket_t sock, struct sockaddr *address,
                                   ares_socklen_t *address_len, void *user_data)
{
  SortAddrinfoSockets *socks = (SortAddrinfoSockets *)user_data;
  const std::string   &dest  = socks->connected[sock];

  if (socks->fatal.count(dest)) {
    return -1;
  }
  SortAddrinfoFillAddr(socks->src[dest], address, address_len);
  return 0;
}

class SortAddrinfoTest : public LibraryTest {
public:
  SortAddrinfoTest() : channel_(nullptr)
  {
    struct ares_socket_functions_ex funcs;

    EXPECT_EQ(ARES_SUCCESS, ares_init(&channel_));
    memset(&funcs, 0, sizeof(funcs));
    funcs.version      = 1;
    funcs.asocket      = SortAddrinfoSocket;
    funcs.aclose       = SortAddrinfoClose;
    funcs.aconnect     = SortAddrinfoConnect;
    funcs.agetsockname = SortAddrinfoGetsockname;
    /* Required by ares_set_socket_functions_ex(), never called here */
    funcs.asetsockopt = [](ares_socket_t, ares_socket_opt_t, const void *,
                           ares_socklen_t, void *) -> int { return 0; };
    funcs.arecvfrom = [](ares_socket_t, void *, size_t, int, struct sockaddr *,
                         ares_socklen_t *,
                         void *) -> ares_ssize_t { return -1; };
    funcs.asendto   = [](ares_socket_t, const void *, size_t, int,
                         const struct sockaddr *, ares_socklen_t,
                         void *) -> ares_ssize_t { return -1; };
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_socket_functions_ex(channel_, &funcs, &socks_));
  }

  ~SortAddrinfoTest()
  {
    ares_destroy(channel_);
  }

  /* Destination with the source address the host would use to reach it.  An
   * empty source makes the destination unreachable. */
  void Add(const std::string &dest, const std::string &src)
  {
    ares_socklen_t len = 0;

    nodes_.emplace_back();
    addrs_.emplace_back();
    memset(&nodes_.back(), 0, sizeof(nodes_.back()));
    memset(&addrs_.back(), 0, sizeof(addrs_.back()));
    SortAddrinfoFillAddr(dest, (struct sockaddr *)(void *)&addrs_.back(), &len);
    nodes_.back().ai_family =
      (dest.find(':') == std::string::npos) ? AF_INET : AF_INET6;
    nodes_.back().ai_addr    = (struct sockaddr *)(void *)&addrs_.back();
    nodes_.back().ai_addrlen = len;
    if (src.empty()) {
      socks_.unreachable.insert(dest);
    } else {
      socks_.src[dest] = src;
    }
  }

  /* Link the nodes in the order added, sort, and return the resulting order */
  std::vector<std::string> Sort(ares_status_t expected = ARES_SUCCESS)
  {
    std::vector<std::string>   result;
    struct ares_addrinfo_node  sentinel;
    struct ares_addrinfo_node *prev = &sentinel;

    memset(&sentinel, 0, sizeof(sentinel));
    for (auto &node : nodes_) {
      prev->ai_next = &node;
      node.ai_next  = nullptr;
      prev          = &node;
    }

    EXPECT_EQ(expected, ares_sortaddrinfo(channel_, &sentinel));

    for (const struct ares_addrinfo_node *node = sentinel.ai_next;
         node != nullptr; node                 = node->ai_next) {
      result.push_back(SortAddrinfoAddrStr(node->ai_addr));
    }
    /* Every socket opened must have been closed again */
    EXPECT_TRUE(socks_.connected.empty());
    return result;
  }

protected:
  ares_channel_t                      *channel_;
  SortAddrinfoSockets                  socks_;
  std::list<struct ares_addrinfo_node> nodes_;
  std::list<struct sockaddr_in6>       addrs_;
};

TEST_F(SortAddrinfoTest, EmptyList)
{
  EXPECT_EQ(std::vector<std::string>(), Sort(ARES_ENODATA));
}

TEST_F(SortAddrinfoTest, SingleAddress)
{
  Add("192.0.2.1", "192.0.2.100");
  EXPECT_EQ(std::vector<std::string>({ "192.0.2.1" }), Sort());
}

/* RFC 6724 section 6, rule 1: avoid unusable destinations */
TEST_F(SortAddrinfoTest, UnreachableLast)
{
  Add("198.51.100.121", "");
  Add("2001:db8:1::1", "");
  Add("192.0.2.1", "192.0.2.100");
  /* The two unreachable ones still rank by precedence between themselves */
  EXPECT_EQ(std::vector<std::string>(
              { "192.0.2.1", "2001:db8:1::1", "198.51.100.121" }),
            Sort());
}

/* RFC 6724 section 10.2, first example: prefer matching scope */
TEST_F(SortAddrinfoTest, PreferMatchingScope)
{
  Add("198.51.100.121", "169.254.13.78");
  Add("2001:db8:1::1", "2001:db8:1::2");
  EXPECT_EQ(std::vector<std::string>({ "2001:db8:1::1", "198.51.100.121" }),
            Sort());
}

/* RFC 6724 section 10.2: prefer matching label, then higher precedence */
TEST_F(SortAddrinfoTest, PreferMatchingLabelAndPrecedence)
{
  /* 6to4 destination reached from a native source: labels differ */
  Add("2002:c633:6401::1", "2001:db8:1::2");
  Add("2001:db8:1::1", "2001:db8:1::2");
  EXPECT_EQ(std::vector<std::string>({ "2001:db8:1::1", "2002:c633:6401::1" }),
            Sort());

  /* Both labels match their source: IPv6 has higher precedence than IPv4 */
  nodes_.clear();
  addrs_.clear();
  Add("198.51.100.121", "198.51.100.117");
  Add("2001:db8:1::1", "2001:db8:1::2");
  EXPECT_EQ(std::vector<std::string>({ "2001:db8:1::1", "198.51.100.121" }),
            Sort());
}

/* RFC 6724 section 2.1 policy table: every destination is reached from a
 * source with the same label and scope, so precedence decides the order */
TEST_F(SortAddrinfoTest, PolicyTablePrecedence)
{
  Add("fec0::1", "fec0::2");                     /* site-local, precedence 1 */
  Add("3ffe::1", "3ffe::2");                     /* 6bone, 1 */
  Add("::192.0.2.1", "::192.0.2.2");             /* IPv4-compatible, 1 */
  Add("fd00::1", "fd00::2");                     /* ULA, 3 */
  Add("2001::1", "2001::2");                     /* Teredo, 5 */
  Add("2002:c633:6401::1", "2002:c633:6401::2"); /* 6to4, 30 */
  Add("::ffff:192.0.2.1", "::ffff:192.0.2.2");   /* IPv4-mapped, 35 */
  Add("2001:db8:1::1", "2001:db8:1::2");         /* everything else, 40 */
  EXPECT_EQ(std::vector<std::string>({
              "2001:db8:1::1",
              "::ffff:192.0.2.1",
              "2002:c633:6401::1",
              "2001::1",
              "fd00::1",
              "fec0::1",
              "3ffe::1",
              "::192.0.2.1",
            }),
            Sort());
}

/* First and last address of each special range against a neighbour just outside
 * it.  No destination has a source address, so only its own scope, label and
 * precedence decide the order. */
TEST_F(SortAddrinfoTest, AddressRangeEdges)
{
  static const struct {
    const char *first;
    const char *second;
  } tests[] = {
    /* Loopback ::1 (precedence 50), and :: which is in no special range */
    { "::1",                 "::2"                      },
    { "::",                  "::1"                      },
    /* IPv4-compatible ::/96 */
    { "::",                  "::2"                      },
    { "::1:0:1",             "::2"                      },
    { "::1:0:1",             "::255.255.255.255"        },
    /* IPv4-mapped ::ffff:0:0/96 */
    { "::fffe:0:1",          "::ffff:0.0.0.0"           },
    { "::1:ffff:0:1",        "::ffff:255.255.255.255"   },
    { "::1:0:0:ffff:0:1",    "::ffff:0.0.0.1"           },
    { "1::ffff:0:1",         "::ffff:0.0.0.1"           },
    /* Teredo 2001::/32 */
    { "2000:ffff::1",        "2001::1"                  },
    { "2001:1::1",           "2001:0:ffff::1"           },
    /* 6to4 2002::/16 */
    { "2001:ffff::1",        "2002::1"                  },
    { "2003::1",             "2002:ffff::1"             },
    /* 6bone 3ffe::/16 */
    { "3ffd:ffff::1",        "3ffe::1"                  },
    { "3fff::1",             "3ffe:ffff::1"             },
    /* ULA fc00::/7 */
    { "fbff:ffff::1",        "fc00::1"                  },
    { "fe00::1",             "fdff:ffff::1"             },
    /* Link-local fe80::/10 sorts first for its smaller scope */
    { "fe80::1",             "fe7f:ffff::1"             },
    { "febf:ffff::1",        "fe7f:ffff::1"             },
    /* Site-local fec0::/10 */
    { "febf:ffff::1",        "fec0::1"                  },
    { "2001:db8::1",         "feff:ffff::1"             },
    /* Multicast ff00::/8: scope is the low four bits of the second byte */
    { "ff02::1",             "ff05::1"                  },
    { "ff12::1",             "ff05::1"                  },
    { "ff05::1",             "ff0e::1"                  }
  };

  for (const auto &t : tests) {
    nodes_.clear();
    addrs_.clear();
    Add(t.second, "");
    Add(t.first, "");
    EXPECT_EQ(std::vector<std::string>({ t.first, t.second }), Sort());
  }
}

/* RFC 6724 section 6, rule 8: prefer smaller scope */
TEST_F(SortAddrinfoTest, PreferSmallerScope)
{
  Add("2001:db8:1::1", "2001:db8:1::2");
  Add("fe80::1", "fe80::2");
  EXPECT_EQ(std::vector<std::string>({ "fe80::1", "2001:db8:1::1" }), Sort());
}

/* RFC 6724 section 6, rule 9: use longest matching prefix.  The destinations
 * first differ from the source at a bit in each quarter of the address. */
TEST_F(SortAddrinfoTest, LongestMatchingPrefix)
{
  const std::string src = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff";

  Add("2001:db8:aaaa:bbbb:cccc:dddd:6eee:ffff", src); /* 96 bits in common */
  Add("2001:db9:aaaa:bbbb:cccc:dddd:eeee:ffff", src); /* 31 */
  Add("2001:db8:aaaa:bbbb:cccc:dddd:eeee:fffe", src); /* 127 */
  Add("2001:db8:aaaa:bbba:cccc:dddd:eeee:ffff", src); /* 63 */
  Add("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", src); /* 128 */
  Add("2001:db8:aaab:bbbb:cccc:dddd:eeee:ffff", src); /* 47 */
  Add("2001:db8:aaaa:bbbb:4ccc:dddd:eeee:ffff", src); /* 64 */
  Add("2001:db8:aaaa:bbbb:cccc:ddd5:eeee:ffff", src); /* 92 */
  Add("2001:db8:2aaa:bbbb:cccc:dddd:eeee:ffff", src); /* 32 */
  EXPECT_EQ(std::vector<std::string>({
              "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff",
              "2001:db8:aaaa:bbbb:cccc:dddd:eeee:fffe",
              "2001:db8:aaaa:bbbb:cccc:dddd:6eee:ffff",
              "2001:db8:aaaa:bbbb:cccc:ddd5:eeee:ffff",
              "2001:db8:aaaa:bbbb:4ccc:dddd:eeee:ffff",
              "2001:db8:aaaa:bbba:cccc:dddd:eeee:ffff",
              "2001:db8:aaab:bbbb:cccc:dddd:eeee:ffff",
              "2001:db8:2aaa:bbbb:cccc:dddd:eeee:ffff",
              "2001:db9:aaaa:bbbb:cccc:dddd:eeee:ffff",
            }),
            Sort());
}

/* RFC 6724 section 6, rule 10: otherwise leave the order unchanged */
TEST_F(SortAddrinfoTest, StableForEqualAddresses)
{
  std::vector<std::string> expected;

  for (int i = 40; i > 0; i--) {
    std::string addr = "192.0.2." + std::to_string(i);
    Add(addr, "192.0.2.100");
    expected.push_back(addr);
  }
  EXPECT_EQ(expected, Sort());
}

/* The list must be left as it was when sorting fails */
TEST_F(SortAddrinfoTest, UnchangedOnFailure)
{
  const std::vector<std::string> expected = { "198.51.100.121", "2001:db8:1::1",
                                              "192.0.2.1" };

  Add("198.51.100.121", "169.254.13.78");
  Add("2001:db8:1::1", "2001:db8:1::2");
  Add("192.0.2.1", "192.0.2.100");

  /* Every allocation failing in turn */
  for (int fail = 1; fail <= 2; fail++) {
    SCOPED_TRACE(fail);
    SetAllocFail(fail);
    EXPECT_EQ(expected, Sort(ARES_ENOMEM));
    ClearFails();
  }

  /* getsockname() failing on the last address */
  socks_.fatal.insert("192.0.2.1");
  EXPECT_EQ(expected, Sort(ARES_ENOTFOUND));
}

static struct ares_addr TestAddr(const std::string &ip)
{
  struct ares_addr addr;

  memset(&addr, 0, sizeof(addr));
  if (ares_inet_pton(AF_INET, ip.c_str(), &addr.addr.addr4) == 1) {
    addr.family = AF_INET;
  } else {
    EXPECT_EQ(1, ares_inet_pton(AF_INET6, ip.c_str(), &addr.addr.addr6)) << ip;
    addr.family = AF_INET6;
  }
  return addr;
}

#  ifdef CARES_USE_CRYPTO
TEST_F(LibraryTest, TlsSessionKeyPort)
{
  ares_server_t server = {};
  ares_conn_t   conn   = {};
  server.addr          = TestAddr("192.0.2.1");
  server.tcp_port      = 853;
  server.tls.use_tls   = ARES_TRUE;
  ares_strcpy(server.tls.hostname, "dns.example", sizeof(server.tls.hostname));
  conn.server = &server;
  conn.port   = server.tcp_port;
  char *key   = ares_tls_session_key(&conn);
  EXPECT_STREQ("1;dns.example@[192.0.2.1]:853", key);
  ares_free(key);

  conn.port = 8853;
  key       = ares_tls_session_key(&conn);
  EXPECT_STREQ("1;dns.example@[192.0.2.1]:8853", key);
  ares_free(key);
}

TEST_F(LibraryTest, DesignatedSessionKey)
{
  ares_server_t server = {};
  ares_conn_t   conn   = {};
  server.addr          = TestAddr("192.0.2.1");
  server.tcp_port      = 853;
  server.tls.use_tls   = ARES_TRUE;
  ares_strcpy(server.tls.hostname, "dns.example", sizeof(server.tls.hostname));
  conn.server = &server;
  conn.port   = server.tcp_port;
  conn.flags  = ARES_CONN_FLAG_DESIGNATED;
  char *key   = ares_tls_session_key(&conn);
  EXPECT_STREQ("1;@[192.0.2.1]:853;dot", key);
  ares_free(key);

  server.tls.hostname[0] = 0;
  server.tls.verify      = ARES_TLS_VERIFY_OPPORTUNISTIC;
  key                    = ares_tls_session_key(&conn);
  EXPECT_STREQ("1;@[192.0.2.1]:853;dot", key);
  ares_free(key);
  conn.flags = ARES_CONN_FLAG_TLS;
  key        = ares_tls_session_key(&conn);
  EXPECT_STREQ("2;@[192.0.2.1]:853", key);
  ares_free(key);
  server.tls.verify = ARES_TLS_VERIFY_STRICT;
  key               = ares_tls_session_key(&conn);
  EXPECT_STREQ("1;@[192.0.2.1]:853", key);
  ares_free(key);
}

/* RFC 7301 section 3.1: names of 1 to 255 bytes, each after its length */
TEST_F(LibraryTest, TlsAlpnAppend)
{
  const std::string longest(255, 'a');
  const std::string too_long(256, 'a');

  const struct {
    std::string   proto;
    ares_status_t status;
    std::string   wire; /* The list after the call, starting with h2 */
  } tests[] = {
    { "dot",    ARES_SUCCESS, "\002h2\003dot"        },
    { longest,  ARES_SUCCESS, "\002h2\377" + longest },
    { "",       ARES_EBADSTR, "\002h2"               },
    { too_long, ARES_EBADSTR, "\002h2"               },
  };

  for (const auto &test : tests) {
    ares_buf_t *buf = ares_buf_create();
    ASSERT_NE(nullptr, buf);
    EXPECT_EQ(ARES_SUCCESS, ares_tls_alpn_append(buf, "h2"));
    EXPECT_EQ(test.status, ares_tls_alpn_append(buf, test.proto.c_str()));

    size_t               len  = 0;
    const unsigned char *data = ares_buf_peek(buf, &len);
    EXPECT_EQ(test.wire,
              std::string(reinterpret_cast<const char *>(data), len));
    ares_buf_destroy(buf);
  }
}

/* Both backends may reject an unsolicited selection before it reaches
 * the post-handshake check. Exercise that check separately too. */
TEST_F(LibraryTest, DesignatedAlpn)
{
  const unsigned char dot[] = "dot";
  const unsigned char doq[] = "doq";
  EXPECT_TRUE(ares_tls_alpn_valid(nullptr, 0));
  EXPECT_TRUE(ares_tls_alpn_valid(dot, 3));
  EXPECT_FALSE(ares_tls_alpn_valid(doq, 3));
  EXPECT_FALSE(ares_tls_alpn_valid(dot, 2));
}

/* Inspect the actual ClientHello, including when the server ignores ALPN.
 * The mock receives a single-record ClientHello (RFC 8446 sections 4.1.2,
 * 4.2 and 5.1), possibly spread over several socket reads. */
static void CheckClientHello(const std::vector<unsigned char> &data,
                             bool                              designated)
{
  std::unique_ptr<ares_buf_t, decltype(&ares_buf_destroy)> holder(
    ares_buf_create_const(data.data(), data.size()), ares_buf_destroy);
  auto buf = holder.get();
  ASSERT_NE(nullptr, buf);
  unsigned char  n;
  unsigned short len;
  bool           sni  = false;
  bool           alpn = false;
  // Record and handshake headers, legacy_version and random.
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, 5 + 4 + 2 + 32));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_fetch_bytes(buf, &n, 1));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, n));    // session ID
  ASSERT_EQ(ARES_SUCCESS, ares_buf_fetch_be16(buf, &len));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, len));  // cipher suites
  ASSERT_EQ(ARES_SUCCESS, ares_buf_fetch_bytes(buf, &n, 1));
  ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, n));    // compression methods
  ASSERT_EQ(ARES_SUCCESS, ares_buf_fetch_be16(buf, &len));
  ASSERT_LE(len, ares_buf_len(buf));
  const size_t remaining = ares_buf_len(buf) - len;
  while (ares_buf_len(buf) > remaining) {
    unsigned short type;
    ASSERT_EQ(ARES_SUCCESS, ares_buf_fetch_be16(buf, &type));
    ASSERT_EQ(ARES_SUCCESS, ares_buf_fetch_be16(buf, &len));
    if (type == 0) {
      sni = true;
    } else if (type == 16) {
      const unsigned char protocols[] = { 0, 4, 3, 'd', 'o', 't' };
      alpn                            = true;
      EXPECT_EQ(sizeof(protocols), len);
      EXPECT_TRUE(ares_buf_begins_with(buf, protocols, sizeof(protocols)));
    }
    ASSERT_EQ(ARES_SUCCESS, ares_buf_consume(buf, len));
  }
  EXPECT_EQ(remaining, ares_buf_len(buf));
  EXPECT_EQ(designated, alpn);
  EXPECT_EQ(!designated, sni);
}

class DesignatedTest : public MockChannelOptsTest {
public:
  explicit DesignatedTest(TlsCertKind kind = kTlsCertIPv4)
    : MockChannelOptsTest(1, AF_INET, true, false, nullptr, 0,
                          MockTLSConfig(TlsServerCtx::Create(kind), true,
                                        "strict", kMockDoTHostname))
  {
  }

  void SetUp() override
  {
    if (tls_ctx_ == nullptr) {
      GTEST_SKIP() << "no mock TLS server";
    }
    channel_->tries             = 1;
    channel_->timeout           = 5000;
    tls_ctx_->capture_handshake = true;
    if (tls_ctx_->alpn == TlsServerCtx::Unavailable) {
      auto server =
        static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
      ares_conn_t *conn = nullptr;
      ares_deferred_cb_enter(channel_);
      auto status = ares_open_connection(&conn, channel_, server, ARES_TRUE,
                                         server_.tcpport());
      ares_deferred_cb_leave(channel_);
      ASSERT_EQ(ARES_ENOTIMP, status);
      ASSERT_EQ(nullptr, conn);
      GTEST_SKIP() << "no ALPN support in the SDK";
    }
  }

  void Open()
  {
    auto server =
      static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
    // Only the designated port reaches the mock. Neither the configured
    // hostname nor opportunistic verification may apply to this connection.
    server->tcp_port    = 0;
    server->tls.use_tls = ARES_FALSE;
    server->tls.verify  = ARES_TLS_VERIFY_OPPORTUNISTIC;
    ares_conn_t *conn   = nullptr;
    ares_deferred_cb_enter(channel_);
    auto status = ares_open_connection(&conn, channel_, server, ARES_FALSE,
                                       server_.tcpport());
    ares_deferred_cb_leave(channel_);
    ASSERT_EQ(ARES_SUCCESS, status);
    ASSERT_NE(nullptr, conn);
    EXPECT_EQ(nullptr, server->tcp_conn);
    EXPECT_EQ(server_.tcpport(), conn->port);
    EXPECT_TRUE(conn->flags & ARES_CONN_FLAG_TCP);
    EXPECT_TRUE(conn->flags & ARES_CONN_FLAG_TLS);
    EXPECT_TRUE(conn->flags & ARES_CONN_FLAG_DESIGNATED);
    // Route one test query through the normal TCP send and receive loop.
    server->tcp_conn = conn;
  }

  void Query(bool success)
  {
    DNSPacket rsp;
    rsp.set_response()
      .set_aa()
      .add_question(new DNSQuestion(kMockDoTHostname, T_A))
      .add_answer(new DNSARR(kMockDoTHostname, 60, { 1, 2, 3, 4 }));
    if (success) {
      EXPECT_CALL(server_, OnRequest(kMockDoTHostname, T_A))
        .WillOnce(SetReply(&server_, &rsp));
    } else {
      EXPECT_CALL(server_, OnRequest(testing::_, testing::_)).Times(0);
    }
    QueryResult result;
    ASSERT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, kMockDoTHostname,
                                              ARES_CLASS_IN, ARES_REC_TYPE_A,
                                              QueryCallback, &result, nullptr));
    Process();
    ASSERT_TRUE(result.done_);
    EXPECT_EQ(success ? ARES_SUCCESS : ARES_ECONNREFUSED, result.status_);
    EXPECT_EQ((size_t)0, result.timeouts_);
  }
};

TEST_F(DesignatedTest, SelectDot)
{
  tls_ctx_->alpn = TlsServerCtx::Dot;
  ASSERT_NO_FATAL_FAILURE(Open());
  Query(true);
  CheckClientHello(tls_ctx_->handshake, true);
  EXPECT_TRUE(tls_ctx_->negotiated_dot);
}

TEST_F(DesignatedTest, NoSelection)
{
  ASSERT_NO_FATAL_FAILURE(Open());
  Query(true);
  CheckClientHello(tls_ctx_->handshake, true);
}

TEST_F(DesignatedTest, WrongProtocol)
{
  tls_ctx_->alpn = TlsServerCtx::Other;
  ASSERT_NO_FATAL_FAILURE(Open());
  Query(false);
  CheckClientHello(tls_ctx_->handshake, true);
}

class DnsNameOnlyTest : public DesignatedTest {
public:
  DnsNameOnlyTest() : DesignatedTest(kTlsCertValid)
  {
  }
};

TEST_F(DnsNameOnlyTest, RejectMissingIP)
{
  ASSERT_NO_FATAL_FAILURE(Open());
  Query(false);
  CheckClientHello(tls_ctx_->handshake, true);
}

TEST_F(DnsNameOnlyTest, ConfiguredServer)
{
  Query(true);
  CheckClientHello(tls_ctx_->handshake, false);
}

TEST_F(DesignatedTest, ResumeWithEarlyData)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data";
  }
  tls_ctx_->alpn = TlsServerCtx::Dot;
  ASSERT_NO_FATAL_FAILURE(Open());
  Query(true);
  ares_conn_t lookup = {};
  lookup.server =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  lookup.port  = server_.tcpport();
  lookup.flags = ARES_CONN_FLAG_DESIGNATED;
  EXPECT_NE(nullptr,
            ares_tls_session_get(channel_->crypto_ctx, &lookup, nullptr));
  lookup.port ^= 1;
  EXPECT_EQ(nullptr,
            ares_tls_session_get(channel_->crypto_ctx, &lookup, nullptr));
  lookup.port               = server_.tcpport();
  lookup.flags              = ARES_CONN_FLAG_TLS;
  lookup.server->tls.verify = ARES_TLS_VERIFY_STRICT;
  EXPECT_EQ(nullptr,
            ares_tls_session_get(channel_->crypto_ctx, &lookup, nullptr));
  lookup.server->tls.hostname[0] = 0;
  lookup.server->tls.verify      = ARES_TLS_VERIFY_OPPORTUNISTIC;
  EXPECT_EQ(nullptr,
            ares_tls_session_get(channel_->crypto_ctx, &lookup, nullptr));
  EXPECT_EQ((size_t)0, server_.TLSEarlyDataQueries());
  ASSERT_NO_FATAL_FAILURE(Open());
  Query(true);
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(1, server_.TLSResumedHandshakes());
  EXPECT_EQ((size_t)1, server_.TLSEarlyDataQueries());
}

/* A configured server can have the same IP, port and verification, but it
 * doesn't offer ALPN and can't use the session for its early data. */
TEST_F(DesignatedTest, ConfiguredServerSession)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data";
  }
  tls_ctx_->alpn = TlsServerCtx::Dot;
  ASSERT_NO_FATAL_FAILURE(Open());
  Query(true);
  auto server =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  server->tcp_port        = server_.tcpport();
  server->tls.use_tls     = ARES_TRUE;
  server->tls.verify      = ARES_TLS_VERIFY_STRICT;
  server->tls.hostname[0] = 0;
  Query(true);
  EXPECT_EQ(2, server_.TLSFullHandshakes());
  EXPECT_EQ(0, server_.TLSResumedHandshakes());
}
#  else
class NoCryptoEndpointTest : public MockChannelOptsTest {
public:
  NoCryptoEndpointTest()
    : MockChannelOptsTest(1, AF_INET, true, false, nullptr, 0)
  {
  }
};

TEST_F(NoCryptoEndpointTest, NeverPlaintext)
{
  auto server =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ares_conn_t *conn = nullptr;
  ares_deferred_cb_enter(channel_);
  auto status =
    ares_open_connection(&conn, channel_, server, ARES_TRUE, server_.tcpport());
  ares_deferred_cb_leave(channel_);
  EXPECT_EQ(ARES_ENOTIMP, status);
  EXPECT_EQ(nullptr, conn);
  EXPECT_EQ(nullptr, server->tcp_conn);
}
#  endif

/* Return base with one bit inverted, bit 0 being the most significant */
static struct ares_addr TestAddrFlipBit(struct ares_addr base, size_t bit)
{
  unsigned char bytes[16];
  size_t        len = (base.family == AF_INET) ? 4 : 16;

  memcpy(bytes, &base.addr, len);
  bytes[bit / 8] = (unsigned char)(bytes[bit / 8] ^ (0x80 >> (bit % 8)));
  memcpy(&base.addr, bytes, len);
  return base;
}

/* ares_subnet_match() as it was before it used the shared prefix helper */
static ares_bool_t TestSubnetMatchReference(const struct ares_addr *addr,
                                            const struct ares_addr *subnet,
                                            unsigned char           netmask)
{
  unsigned char a[16];
  unsigned char s[16];
  size_t        len = (addr->family == AF_INET) ? 4 : 16;
  size_t        i;

  if (addr->family != subnet->family || netmask > len * 8) {
    return ARES_FALSE;
  }
  memcpy(a, &addr->addr, len);
  memcpy(s, &subnet->addr, len);

  for (i = 0; i < len && netmask > 0; i++) {
    unsigned char mask = 0xff;
    if (netmask < 8) {
      mask    = (unsigned char)(mask << (8 - netmask));
      netmask = 0;
    } else {
      netmask = (unsigned char)(netmask - 8);
    }
    if ((a[i] & mask) != (s[i] & mask)) {
      return ARES_FALSE;
    }
  }
  return ARES_TRUE;
}

class SvcbTest : public LibraryTest {
protected:
  SvcbTest()
  {
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_create(&rec, 0, ARES_FLAG_QR, ARES_OPCODE_QUERY,
                                     ARES_RCODE_NOERROR));
  }

  ~SvcbTest() override
  {
    ares_dns_record_destroy(rec);
  }

  ares_dns_rr_t *Add(ares_dns_rec_type_t type = ARES_REC_TYPE_SVCB,
                     const char *owner = "svc.example", unsigned int ttl = 60,
                     ares_dns_section_t section = ARES_SECTION_ANSWER,
                     ares_dns_class_t   cls     = ARES_CLASS_IN)
  {
    ares_dns_rr_t *rr = nullptr;
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&rr, rec, section, owner, type, cls, ttl));
    return rr;
  }

  void Param(ares_dns_rr_t *rr, unsigned short key,
             const std::vector<unsigned char> &value)
  {
    auto params = ares_dns_rr_get_type(rr) == ARES_REC_TYPE_HTTPS
                    ? ARES_RR_HTTPS_PARAMS
                    : ARES_RR_SVCB_PARAMS;
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_opt(rr, params, key, value.data(), value.size()));
  }

  ares_dns_record_t *rec = nullptr;
};

TEST_F(SvcbTest, Alpn)
{
  auto        rr = Add(ARES_REC_TYPE_HTTPS);
  ares_bool_t found;
  EXPECT_EQ(ARES_ENODATA, ares_dns_svcb_alpn(rr, "dot", &found));
  Param(rr, ARES_SVCB_PARAM_ALPN, { 2, 'h', '2', 3, 'd', 'o', 't' });
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_alpn(rr, "dot", &found));
  EXPECT_TRUE(found);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_alpn(rr, "Dot", &found));
  EXPECT_FALSE(found);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_alpn(rr, "do", &found));
  EXPECT_FALSE(found);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_alpn(rr, "dots", &found));
  EXPECT_FALSE(found);
  for (const auto &v : std::vector<std::vector<unsigned char>>{
         {},
         { 0 },
         { 4, 'd', 'o', 't' },
         { 3, 'd', 'o', 't', 0 }
  }) {
    Param(rr, ARES_SVCB_PARAM_ALPN, v);
    EXPECT_EQ(ARES_EBADRESP, ares_dns_svcb_alpn(rr, "dot", &found));
  }
}

TEST_F(SvcbTest, Port)
{
  auto           rr   = Add();
  unsigned short port = 853;
  EXPECT_EQ(ARES_ENODATA, ares_dns_svcb_port(rr, &port));
  EXPECT_EQ(853, port);
  Param(rr, ARES_SVCB_PARAM_PORT, { 1, 2 });
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_port(rr, &port));
  EXPECT_EQ(258, port);
  for (const auto &v : std::vector<std::vector<unsigned char>>{
         {},
         { 1 },
         { 1, 2, 3 }
  }) {
    Param(rr, ARES_SVCB_PARAM_PORT, v);
    EXPECT_EQ(ARES_EBADRESP, ares_dns_svcb_port(rr, &port));
  }
}

TEST_F(SvcbTest, AddressHints)
{
  auto        rr = Add();
  auto        v4 = TestAddr("192.0.2.1");
  auto        v6 = TestAddr("2001:db8::1");
  ares_bool_t found;
  EXPECT_EQ(ARES_ENODATA, ares_dns_svcb_hint(rr, &v4, &found));
  Param(rr, ARES_SVCB_PARAM_IPV4HINT, { 192, 0, 2, 2, 192, 0, 2, 1 });
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_hint(rr, &v4, &found));
  EXPECT_TRUE(found);
  v4 = TestAddr("192.0.2.3");
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_hint(rr, &v4, &found));
  EXPECT_FALSE(found);
  Param(rr, ARES_SVCB_PARAM_IPV6HINT,
        { 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 });
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_hint(rr, &v6, &found));
  EXPECT_TRUE(found);
  for (const auto &v : std::vector<std::vector<unsigned char>>{
         {},
         { 1, 2, 3, 4 }
  }) {
    Param(rr, ARES_SVCB_PARAM_IPV6HINT, v);
    EXPECT_EQ(ARES_EBADRESP, ares_dns_svcb_hint(rr, &v6, &found));
    EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_hint(rr, &v4, &found));
  }
  rr = Add();
  for (const auto &v : std::vector<std::vector<unsigned char>>{
         {},
         { 1, 2, 3 },
         { 192, 0, 2, 3, 1 }
  }) {
    Param(rr, ARES_SVCB_PARAM_IPV4HINT, v);
    EXPECT_EQ(ARES_EBADRESP, ares_dns_svcb_hint(rr, &v4, &found));
    EXPECT_EQ(ARES_ENODATA, ares_dns_svcb_hint(rr, &v6, &found));
  }
  v4.family = AF_UNSPEC;
  EXPECT_EQ(ARES_EFORMERR, ares_dns_svcb_hint(rr, &v4, &found));
}

static ares_bool_t AlpnOnly(unsigned short key)
{
  return key == ARES_SVCB_PARAM_ALPN ? ARES_TRUE : ARES_FALSE;
}

static ares_bool_t AlpnOrPort(unsigned short key)
{
  return AlpnOnly(key) || key == ARES_SVCB_PARAM_PORT ? ARES_TRUE : ARES_FALSE;
}

TEST_F(SvcbTest, Mandatory)
{
  auto        rr = Add();
  ares_bool_t supported;
  EXPECT_EQ(ARES_ENODATA, ares_dns_svcb_mandatory(rr, AlpnOrPort, &supported));
  Param(rr, ARES_SVCB_PARAM_ALPN, { 2, 'h', '2' });
  Param(rr, ARES_SVCB_PARAM_PORT, { 0, 80 });
  Param(rr, ARES_SVCB_PARAM_MANDATORY, { 0, 1, 0, 3 });
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_mandatory(rr, AlpnOrPort, &supported));
  EXPECT_TRUE(supported);
  EXPECT_EQ(ARES_SUCCESS, ares_dns_svcb_mandatory(rr, AlpnOnly, &supported));
  EXPECT_FALSE(supported);
  for (const auto &v : std::vector<std::vector<unsigned char>>{
         {},
         { 0 },
         { 0, 0 },
         { 0, 3, 0, 1 },
         { 0, 1, 0, 1 },
         { 0, 4 }
  }) {
    Param(rr, ARES_SVCB_PARAM_MANDATORY, v);
    EXPECT_EQ(ARES_EBADRESP,
              ares_dns_svcb_mandatory(rr, AlpnOrPort, &supported));
  }
}

TEST_F(SvcbTest, AllocationFailure)
{
  auto           rr = Add();
  unsigned short port;
  Param(rr, ARES_SVCB_PARAM_PORT, { 3, 85 });
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_dns_svcb_port(rr, &port));
}

class DdrTest : public SvcbTest {
protected:
  DdrTest()
  {
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_query_add(rec, "svc.example", ARES_REC_TYPE_SVCB,
                                        ARES_CLASS_IN));
  }

  ares_dns_rr_t *Service(unsigned int lifetime = 60,
                         const char  *target   = "dns.example",
                         const char  *owner    = "svc.example")
  {
    auto rr = Add(ARES_REC_TYPE_SVCB, owner, lifetime);
    EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_SVCB_PRIORITY, 1));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_str(rr, ARES_RR_SVCB_TARGET, target));
    Param(rr, ARES_SVCB_PARAM_ALPN, { 3, 'd', 'o', 't' });
    Param(rr, ARES_SVCB_PARAM_IPV4HINT, { 192, 0, 2, 1 });
    return rr;
  }

  void Alias(const char *target, unsigned int lifetime = 60,
             const char *owner = "svc.example")
  {
    auto rr = Add(ARES_REC_TYPE_SVCB, owner, lifetime);
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_str(rr, ARES_RR_SVCB_TARGET, target));
  }

  void Address(const char *ip, const char *name = "dns.example")
  {
    auto a = TestAddr(ip);
    if (a.family == AF_INET) {
      auto rr = Add(ARES_REC_TYPE_A, name, 60, ARES_SECTION_ADDITIONAL);
      ASSERT_EQ(ARES_SUCCESS,
                ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &a.addr.addr4));
    } else {
      auto rr = Add(ARES_REC_TYPE_AAAA, name, 60, ARES_SECTION_ADDITIONAL);
      ASSERT_EQ(ARES_SUCCESS,
                ares_dns_rr_set_addr6(rr, ARES_RR_AAAA_ADDR, &a.addr.addr6));
    }
  }

  void Check(bool usable, unsigned int ttl = 0, const char *alias = nullptr,
             ares_status_t status = ARES_SUCCESS)
  {
    ares_bool_t  result   = ARES_TRUE;
    unsigned int lifetime = 123;
    const char  *next     = "unset";
    EXPECT_EQ(status, ares_ddr_select(rec, &addr, &result, &lifetime, &next));
    EXPECT_EQ(usable, result == ARES_TRUE);
    EXPECT_EQ(ttl, lifetime);
    EXPECT_STREQ(alias, next);
  }

  struct ares_addr addr = TestAddr("192.0.2.1");
};

TEST_F(DdrTest, DefaultAndExplicitPort)
{
  Service(90);
  Check(true, 90);
  Param(Service(30), ARES_SVCB_PARAM_PORT, { 3, 85 });
  Check(true, 30);
  Service(50);
  Check(true, 30);
}

TEST_F(DdrTest, Question)
{
  Service();
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_set_type(rec, 0, ARES_REC_TYPE_HTTPS));
  Check(false, 0, nullptr, ARES_EBADRESP);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_set_type(rec, 0, ARES_REC_TYPE_SVCB));
  Check(true, 60);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(rec, "svc.example", ARES_REC_TYPE_SVCB,
                                      ARES_CLASS_IN));
  Check(false, 0, nullptr, ARES_EBADRESP);
}

TEST_F(DdrTest, QuestionClass)
{
  ares_dns_record_destroy(rec);
  rec = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&rec, 0, ARES_FLAG_QR, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(rec, "svc.example", ARES_REC_TYPE_SVCB,
                                      ARES_CLASS_CHAOS));
  Service();
  Check(false, 0, nullptr, ARES_EBADRESP);
}

/* Records with another owner or class aren't part of the RRset */
TEST_F(DdrTest, OtherRecordSets)
{
  Service(90);
  Service(10, "dns.example", "other.example");
  Add(ARES_REC_TYPE_SVCB, "svc.example", 60, ARES_SECTION_ANSWER,
      ARES_CLASS_CHAOS);
  Add(ARES_REC_TYPE_A, "dns.example", 60, ARES_SECTION_ADDITIONAL,
      ARES_CLASS_CHAOS);
  Check(true, 90);
}

TEST_F(DdrTest, OtherPorts)
{
  Param(Service(1), ARES_SVCB_PARAM_PORT, { 0, 53 });
  Param(Service(2), ARES_SVCB_PARAM_PORT, { 0x20, 0x55 });
  Check(false);
  Service();
  Check(true, 60);
}

TEST_F(DdrTest, NoDot)
{
  Param(Service(), ARES_SVCB_PARAM_ALPN, { 2, 'h', '2' });
  Check(false);
}

TEST_F(DdrTest, UnsupportedMandatory)
{
  auto rr = Service();
  Param(rr, ARES_SVCB_PARAM_MANDATORY, { 0, 7 });
  Param(rr, ARES_SVCB_PARAM_DOHPATH, { '/' });
  Check(false);
}

TEST_F(DdrTest, MalformedSibling)
{
  Service();
  auto rr = Service();
  Param(rr, ARES_SVCB_PARAM_PORT, { 1 });
  Check(false, 0, nullptr, ARES_EBADRESP);
  Param(rr, ARES_SVCB_PARAM_PORT, { 0, 53 });
  Param(rr, ARES_SVCB_PARAM_ALPN, { 0 });
  Check(false, 0, nullptr, ARES_EBADRESP);
  Param(rr, ARES_SVCB_PARAM_ALPN, { 2, 'h', '2' });
  Param(rr, ARES_SVCB_PARAM_IPV6HINT, { 1 });
  Check(false, 0, nullptr, ARES_EBADRESP);
}

/* A hint of either family must hold complete addresses, whichever family the
 * resolver has. */
TEST_F(DdrTest, MalformedHint)
{
  auto rr = Service();
  Param(rr, ARES_SVCB_PARAM_IPV6HINT, { 192, 0, 2, 1 });
  Check(false, 0, nullptr, ARES_EBADRESP);
  addr = TestAddr("2001:db8::1");
  Check(false, 0, nullptr, ARES_EBADRESP);
  Param(rr, ARES_SVCB_PARAM_IPV6HINT,
        { 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 });
  Check(true, 60);
  Param(rr, ARES_SVCB_PARAM_IPV4HINT, { 192, 0, 2 });
  Check(false, 0, nullptr, ARES_EBADRESP);
  addr = TestAddr("192.0.2.1");
  Check(false, 0, nullptr, ARES_EBADRESP);
}

TEST_F(DdrTest, AddressFamily)
{
  Service();
  addr.family = AF_UNSPEC;
  Check(false, 0, nullptr, ARES_EFORMERR);
}

TEST_F(DdrTest, MissingMandatoryKey)
{
  Service();
  Param(Service(), ARES_SVCB_PARAM_MANDATORY, { 0, 3 });
  Check(false, 0, nullptr, ARES_EBADRESP);
}

TEST_F(DdrTest, InvalidNoDefaultAlpn)
{
  Param(Service(), ARES_SVCB_PARAM_NO_DEFAULT_ALPN, { 1 });
  Check(false, 0, nullptr, ARES_EBADRESP);
}

TEST_F(DdrTest, ResolverArpa)
{
  Service(10, "resolver.arpa");
  Service(20, "dns.Resolver.Arpa");
  Check(false);
}

TEST_F(DdrTest, MismatchedHint)
{
  Param(Service(), ARES_SVCB_PARAM_IPV4HINT, { 192, 0, 2, 2 });
  Check(false);
  Address("192.0.2.1");
  Check(true, 60);
}

TEST_F(DdrTest, AdditionalByFamily)
{
  Service();
  Address("2001:db8::1");
  Address("192.0.2.2", "other.example");
  Check(true, 60);
  Address("192.0.2.2");
  Check(false);
  addr = TestAddr("2001:db8::1");
  Check(true, 60);
}

TEST_F(DdrTest, ServiceRoot)
{
  Service(60, ".");
  Address("192.0.2.2", "svc.example");
  Check(false);
  Address("192.0.2.1", "svc.example");
  Check(true, 60);
}

TEST_F(DdrTest, AliasFirst)
{
  Service(10);
  Alias("other.example");
  Check(false, 60, "other.example");
}

TEST_F(DdrTest, AliasTTL)
{
  Alias("other.example", 40, "next.example");
  auto rr = Add(ARES_REC_TYPE_CNAME, "svc.example", 50);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_CNAME_CNAME, "mid.example"));
  Check(false);
  rr = Add(ARES_REC_TYPE_CNAME, "mid.example", 45);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_CNAME_CNAME, "next.example"));
  Check(false, 40, "other.example");
}

TEST_F(DdrTest, AliasCnameTTL)
{
  Alias("other.example", 40, "next.example");
  auto rr = Add(ARES_REC_TYPE_CNAME, "svc.example", 20);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_CNAME_CNAME, "next.example"));
  Check(false, 20, "other.example");
}

/* RFC 9460 sections 2.4.1 and 2.4.2 */
TEST_F(DdrTest, AliasIgnoresParameters)
{
  Param(Service(), ARES_SVCB_PARAM_PORT, { 1 });
  Check(false, 0, nullptr, ARES_EBADRESP);
  auto rr = Service(60, "other.example");
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_SVCB_PRIORITY, 0));
  Param(rr, ARES_SVCB_PARAM_ALPN, { 0 });
  Check(false, 60, "other.example");
}

TEST_F(DdrTest, AliasRoot)
{
  Alias("");
  Service();
  Check(false, 60);
}

TEST_F(DdrTest, CnameFirst)
{
  Alias("alias.example");
  Service(15, "dns.example", "next.example");
  auto rr = Add(ARES_REC_TYPE_CNAME);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_CNAME_CNAME, "Next.example"));
  Check(true, 15);
}

TEST_F(DdrTest, CnameTTL)
{
  Service(90, "dns.example", "next.example");
  auto rr = Add(ARES_REC_TYPE_CNAME, "svc.example", 20);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_CNAME_CNAME, "next.example"));
  Check(true, 20);
  Param(Service(10, "dns.example", "next.example"), ARES_SVCB_PARAM_PORT,
        { 0, 53 });
  Check(true, 20);
}

TEST_F(DdrTest, CnameLoop)
{
  auto rr = Add(ARES_REC_TYPE_CNAME);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_str(rr, ARES_RR_CNAME_CNAME, "svc.example"));
  Check(false, 0, nullptr, ARES_EBADRESP);
}

TEST_F(DdrTest, AnswerLimit)
{
  for (int i = 0; i < 64; i++) {
    Service();
  }
  Check(true, 60);
  Service();
  Check(false, 0, nullptr, ARES_EBADRESP);
}

TEST_F(DdrTest, AdditionalLimit)
{
  Service();
  for (int i = 0; i < 64; i++) {
    Address("192.0.2.1");
  }
  Check(true, 60);
  Address("192.0.2.1");
  Check(false, 0, nullptr, ARES_EBADRESP);
}

TEST_F(DdrTest, AllocationFailure)
{
  Service();
  SetAllocFail(1);
  Check(false, 0, nullptr, ARES_ENOMEM);
}

TEST_F(LibraryTest, AddrEqual)
{
  auto a = TestAddr("192.0.2.1");
  auto b = TestAddr("192.0.2.2");
  auto c = TestAddr("2001:db8::1");
  auto d = TestAddr("2001:db8::2");
  EXPECT_TRUE(ares_addr_equal(&a, &a));
  EXPECT_TRUE(ares_addr_equal(&c, &c));
  EXPECT_FALSE(ares_addr_equal(&a, &b));
  EXPECT_FALSE(ares_addr_equal(&c, &d));
  EXPECT_FALSE(ares_addr_equal(&a, &c));
  EXPECT_FALSE(ares_addr_equal(&a, nullptr));
  EXPECT_FALSE(ares_addr_equal(nullptr, &a));
  EXPECT_TRUE(ares_addr_equal(nullptr, nullptr));
  a.family = b.family = AF_UNSPEC;
  EXPECT_TRUE(ares_addr_equal(&a, &b));
}

TEST_F(LibraryTest, AddrBytes)
{
  struct ares_addr     v4           = TestAddr("192.0.2.129");
  struct ares_addr     v6           = TestAddr("2001:db8::ff01");
  const unsigned char  v4_bytes[4]  = { 192, 0, 2, 129 };
  const unsigned char  v6_bytes[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0,    0,
                                        0,    0,    0,    0,    0, 0, 0xff, 1 };
  const unsigned char *bytes;
  size_t               len = 99;

  bytes = ares_addr_bytes(&v4, &len);
  ASSERT_EQ((const unsigned char *)&v4.addr.addr4, bytes);
  ASSERT_EQ(sizeof(v4_bytes), len);
  EXPECT_EQ(0, memcmp(v4_bytes, bytes, len));

  bytes = ares_addr_bytes(&v6, &len);
  ASSERT_EQ((const unsigned char *)&v6.addr.addr6, bytes);
  ASSERT_EQ(sizeof(v6_bytes), len);
  EXPECT_EQ(0, memcmp(v6_bytes, bytes, len));

  /* Callers fail closed on NULL, so nothing may be reported for an address
   * that isn't IPv4 or IPv6 */
  struct ares_addr unknown = v4;
  unknown.family           = AF_UNSPEC;
  EXPECT_EQ(nullptr, ares_addr_bytes(&unknown, &len));
  EXPECT_EQ((size_t)0, len);

  len = 99;
  EXPECT_EQ(nullptr, ares_addr_bytes(NULL, &len));
  EXPECT_EQ((size_t)0, len);
}

/* A client cookie is only for the source address it was generated for: a new
 * address gets a new one and drops the server cookie, the same one keeps both
 */
TEST_F(DefaultChannelTest, CookieClientIPChange)
{
  const char *ips[][2] = {
    { "192.0.2.1",   "192.0.2.2"   },
    { "2001:db8::1", "2001:db8::2" },
    { "192.0.2.1",   "2001:db8::1" }
  };
  ares_timeval_t now;

  ares_tvnow(&now);

  for (const auto &ip : ips) {
    ares_server_t      server;
    ares_conn_t        conn;
    ares_dns_record_t *dnsrec = nullptr;
    ares_dns_rr_t     *rr     = nullptr;
    unsigned char      value[16];

    SCOPED_TRACE(ip[1]);
    memset(&server, 0, sizeof(server));
    memset(&conn, 0, sizeof(conn));
    server.channel = channel_;
    conn.server    = &server;
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_record_create(&dnsrec, 0, 0, ARES_OPCODE_QUERY,
                                     ARES_RCODE_NOERROR));
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
                                     ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));

    conn.self_ip = TestAddr(ip[0]);
    EXPECT_EQ(ARES_SUCCESS, ares_cookie_apply(dnsrec, &conn, &now));
    ASSERT_EQ((size_t)8, server.cookie.value_len);

    /* As if the server had replied with its cookie */
    memset(server.cookie.value + 8, 0xab, 8);
    server.cookie.value_len = 16;
    server.cookie.state     = ARES_COOKIE_SUPPORTED;
    memcpy(value, server.cookie.value, sizeof(value));

    EXPECT_EQ(ARES_SUCCESS, ares_cookie_apply(dnsrec, &conn, &now));
    ASSERT_EQ(sizeof(value), server.cookie.value_len);
    EXPECT_EQ(0, memcmp(value, server.cookie.value, sizeof(value)));

    conn.self_ip = TestAddr(ip[1]);
    EXPECT_EQ(ARES_SUCCESS, ares_cookie_apply(dnsrec, &conn, &now));
    EXPECT_EQ((size_t)8, server.cookie.value_len);
    EXPECT_NE(0, memcmp(value, server.cookie.value, 8));

    ares_dns_record_destroy(dnsrec);
  }
}

TEST_F(LibraryTest, AddrCommonPrefixLen)
{
  const char *bases[] = {
    "0.0.0.0", "255.255.255.255", "192.0.2.129",
    "::",      "2001:db8:1::1",   "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
  };

  for (const char *ip : bases) {
    struct ares_addr base = TestAddr(ip);
    size_t           bits = (base.family == AF_INET) ? 32 : 128;

    SCOPED_TRACE(ip);
    EXPECT_EQ(bits, ares_addr_common_prefix_len(&base, &base));

    /* The first differing bit decides, no matter what follows it */
    for (size_t bit = 0; bit < bits; bit++) {
      struct ares_addr other = TestAddrFlipBit(base, bit);
      EXPECT_EQ(bit, ares_addr_common_prefix_len(&base, &other)) << bit;
      EXPECT_EQ(bit, ares_addr_common_prefix_len(&other, &base)) << bit;
      if (bit + 1 < bits) {
        other = TestAddrFlipBit(other, bits - 1);
        EXPECT_EQ(bit, ares_addr_common_prefix_len(&base, &other)) << bit;
      }
    }
  }

  struct ares_addr v4  = TestAddr("192.0.2.1");
  struct ares_addr v6  = TestAddr("2001:db8::1");
  struct ares_addr v4b = TestAddr("192.0.2.129");
  EXPECT_EQ((size_t)24, ares_addr_common_prefix_len(&v4, &v4b));
  EXPECT_EQ((size_t)0, ares_addr_common_prefix_len(&v4, &v6));
  EXPECT_EQ((size_t)0, ares_addr_common_prefix_len(&v6, &v4));
  EXPECT_EQ((size_t)0, ares_addr_common_prefix_len(NULL, &v4));
  EXPECT_EQ((size_t)0, ares_addr_common_prefix_len(&v4, NULL));

  struct ares_addr unknown = v4;
  unknown.family           = AF_UNSPEC;
  EXPECT_EQ((size_t)0, ares_addr_common_prefix_len(&unknown, &unknown));
}

TEST_F(LibraryTest, SubnetMatch)
{
  struct ares_addr addr   = TestAddr("192.0.2.129");
  struct ares_addr subnet = TestAddr("192.0.2.0");

  EXPECT_TRUE(ares_subnet_match(&addr, &subnet, 0));
  EXPECT_TRUE(ares_subnet_match(&addr, &subnet, 24));
  EXPECT_FALSE(ares_subnet_match(&addr, &subnet, 25));
  EXPECT_FALSE(ares_subnet_match(&addr, &subnet, 32));
  EXPECT_TRUE(ares_subnet_match(&addr, &addr, 32));
  EXPECT_FALSE(ares_subnet_match(&addr, &addr, 33));

  addr   = TestAddr("fe80::1");
  subnet = TestAddr("fe80::");
  EXPECT_TRUE(ares_subnet_match(&addr, &subnet, 10));
  EXPECT_TRUE(ares_subnet_match(&addr, &subnet, 127));
  EXPECT_FALSE(ares_subnet_match(&addr, &subnet, 128));
  EXPECT_TRUE(ares_subnet_match(&addr, &addr, 128));
  EXPECT_FALSE(ares_subnet_match(&addr, &addr, 129));
  EXPECT_TRUE(ares_addr_is_linklocal(&addr));
  addr = TestAddr("fec0::1");
  EXPECT_FALSE(ares_subnet_match(&addr, &subnet, 10));
  EXPECT_TRUE(ares_subnet_match(&addr, &subnet, 9));
  EXPECT_FALSE(ares_addr_is_linklocal(&addr));

  /* Families must match */
  subnet = TestAddr("0.0.0.0");
  EXPECT_FALSE(ares_subnet_match(&addr, &subnet, 0));

  /* Every netmask, with the addresses first differing at every bit */
  const char *bases[] = { "198.51.100.77", "2001:db8:85a3::8a2e:370:7334" };
  for (const char *ip : bases) {
    struct ares_addr base = TestAddr(ip);
    size_t           bits = (base.family == AF_INET) ? 32 : 128;

    SCOPED_TRACE(ip);
    for (size_t bit = 0; bit < bits; bit++) {
      struct ares_addr other = TestAddrFlipBit(base, bit);
      for (size_t netmask = 0; netmask <= bits + 1; netmask++) {
        EXPECT_EQ(
          TestSubnetMatchReference(&other, &base, (unsigned char)netmask),
          ares_subnet_match(&other, &base, (unsigned char)netmask))
          << bit << "/" << netmask;
        EXPECT_EQ(bit >= netmask && netmask <= bits ? ARES_TRUE : ARES_FALSE,
                  ares_subnet_match(&other, &base, (unsigned char)netmask))
          << bit << "/" << netmask;
      }
    }
  }
}
#endif /* !CARES_SYMBOL_HIDING */

}  // namespace test
}  // namespace ares
