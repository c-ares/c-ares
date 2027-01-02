/* MIT License
 *
 * Copyright (c) 1998 Massachusetts Institute of Technology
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
#ifndef __ARES_STR_H
#define __ARES_STR_H

CARES_EXTERN char *ares_strdup(const char *s1);

/*! Scan up to maxlen bytes for the first NULL character and return
 *  its index, or maxlen if not found.  The function only returns
 *  maxlen if the first maxlen bytes were not NULL characters; it
 *  makes no guarantee for what \c str[maxlen] (if defined) is, and
 *  does not access it.  It is behaving like the POSIX \c strnlen()
 *  function, except that it returns 0 if the \p str pointer is \c
 *  NULL.
 *
 *  \param[in] str    The string to scan for the NULL character
 *  \param[in] maxlen The maximum number of bytes to scan
 *  \return Index of first NULL byte. Between 0 and maxlen (inclusive).
 */
CARES_EXTERN size_t ares_strnlen(const char *str, size_t maxlen);

CARES_EXTERN size_t ares_strlen(const char *str);

/*! Copy string from source to destination with destination buffer size
 *  provided.  The destination is guaranteed to be null terminated, if the
 *  provided buffer isn't large enough, only those bytes from the source that
 *  will fit will be copied.
 *
 *  \param[out] dest       Destination buffer
 *  \param[in]  src        Source to copy
 *  \param[in]  dest_size  Size of destination buffer
 *  \return String length.  Will be at most dest_size-1
 */
CARES_EXTERN size_t ares_strcpy(char *dest, const char *src, size_t dest_size);

CARES_EXTERN ares_bool_t ares_str_isnum(const char *str);
CARES_EXTERN ares_bool_t ares_str_isalnum(const char *str);

/*! Parse a base-10 unsigned integer from a NULL-terminated string.  Unlike
 *  atoi(), this rejects overflow, leading or trailing garbage (a sign,
 *  whitespace, or non-digit characters), and any value that does not fit
 *  within the caller-provided maximum.
 *
 *  \param[in]  str  String to parse.  May be NULL or empty, in which case
 *                   ARES_FALSE is returned.
 *  \param[in]  max  Largest value considered valid.  Values above UINT_MAX
 *                   are capped to UINT_MAX since out is an unsigned int.
 *  \param[out] out  On success, receives the parsed value.  Untouched on
 *                   failure.
 *  \return ARES_TRUE if a valid in-range integer was parsed, ARES_FALSE
 *          otherwise.
 */
CARES_EXTERN ares_bool_t ares_str_parse_uint(const char *str, unsigned long max,
                                             unsigned int *out);

CARES_EXTERN void ares_str_ltrim(char *str);
CARES_EXTERN void ares_str_rtrim(char *str);
CARES_EXTERN void ares_str_trim(char *str);
CARES_EXTERN void ares_str_lower(char *str);

CARES_EXTERN unsigned char ares_tolower(unsigned char c);

/*! Find the first occurrence of a character in a NULL-terminated string.
 *  This takes the place of strchr(): newer C libraries make strchr() a macro
 *  that needs C11 _Generic.  Use ares_strchr_mut() when the result is written
 *  through.
 *
 *  \param[in] str  NULL-terminated string to search, may be NULL
 *  \param[in] c    character to find.  The NULL terminator is never found.
 *  \return pointer to the first occurrence of c in str, or NULL if not found,
 *          if str is NULL or if c is '\0'
 */
CARES_EXTERN const char *ares_strchr(const char *str, char c);

/*! Same as ares_strchr(), but for a modifiable string, so the caller can
 *  write through the result, such as to terminate the string there.
 *
 *  \param[in] str  NULL-terminated string to search, may be NULL
 *  \param[in] c    character to find.  The NULL terminator is never found.
 *  \return pointer to the first occurrence of c in str, or NULL if not found,
 *          if str is NULL or if c is '\0'
 */
CARES_EXTERN char *ares_strchr_mut(char *str, char c);

/*! Get the value of a hexadecimal digit.  This does not depend on the locale
 *  and accepts both upper and lower case.
 *
 *  \param[in]  c    character to convert
 *  \param[out] val  value of the digit, 0 to 15.  Not touched if c is not a
 *                   hexadecimal digit.
 *  \return ARES_TRUE if c is a hexadecimal digit, ARES_FALSE otherwise (or
 *          if val is NULL)
 */
CARES_EXTERN ares_bool_t ares_xdigit_val(unsigned char c, unsigned int *val);
CARES_EXTERN unsigned char *ares_memmem(const unsigned char *big,
                                        size_t               big_len,
                                        const unsigned char *little,
                                        size_t               little_len);
CARES_EXTERN ares_bool_t ares_memeq(const unsigned char *ptr,
                                    const unsigned char *val, size_t len);
CARES_EXTERN ares_bool_t ares_memeq_ci(const unsigned char *ptr,
                                       const unsigned char *val, size_t len);
CARES_EXTERN ares_bool_t ares_is_hostname(const char *str);

/*! Whether the string has the form of an IPv4 address: one to four numbers
 *  separated by dots, each decimal, octal or hexadecimal with a 0x prefix, as
 *  inet_aton() accepts.  The numbers are not range checked, since RFC 1123
 *  section 2.1 rules out the form itself for a hostname.
 *
 *  \param[in]  str           String to evaluate, may be NULL if len is 0
 *  \param[in]  len           Number of characters of the string to evaluate
 *  \param[out] is_ipv4_form  ARES_TRUE if these characters have the form of an
 *                            IPv4 address, ARES_FALSE if not
 *  \return ARES_SUCCESS, ARES_ENOMEM if out of memory, or ARES_EFORMERR on
 *          misuse
 */
CARES_EXTERN ares_status_t ares_str_is_ipv4_form(const char *str, size_t len,
                                                 ares_bool_t *is_ipv4_form);

/*! Validate the string provided is printable.  The length specified must be
 *  at least the size of the buffer provided.  If a NULL-terminator is hit
 *  before the length provided is hit, this will not be considered a valid
 *  printable string.  This does not validate that the string is actually
 *  NULL terminated.
 *
 *  \param[in] str  Buffer containing string to evaluate.
 *  \param[in] len  Number of characters to evaluate within provided buffer.
 *                  If 0, will return TRUE since it did not hit an exception.
 *  \return ARES_TRUE if the entire string is printable, ARES_FALSE if not.
 */
CARES_EXTERN ares_bool_t ares_str_isprint(const char *str, size_t len);

/* We only care about ASCII rules */
#define ares_isascii(x) (((unsigned char)x) <= 127)

#define ares_isdigit(x) (((unsigned char)x) >= '0' && ((unsigned char)x) <= '9')

#define ares_isxdigit(x)                                       \
  (ares_isdigit(x) ||                                          \
   (((unsigned char)x) >= 'a' && ((unsigned char)x) <= 'f') || \
   (((unsigned char)x) >= 'A' && ((unsigned char)x) <= 'F'))

#define ares_isupper(x) (((unsigned char)x) >= 'A' && ((unsigned char)x) <= 'Z')

#define ares_islower(x) (((unsigned char)x) >= 'a' && ((unsigned char)x) <= 'z')

#define ares_isalpha(x) (ares_islower(x) || ares_isupper(x))

#define ares_isspace(x)                                            \
  (((unsigned char)(x)) == '\r' || ((unsigned char)(x)) == '\t' || \
   ((unsigned char)(x)) == ' ' || ((unsigned char)(x)) == '\v' ||  \
   ((unsigned char)(x)) == '\f' || ((unsigned char)(x)) == '\n')

#define ares_isprint(x) \
  (((unsigned char)(x)) >= 0x20 && ((unsigned char)(x)) <= 0x7E)

/* Character set allowed by hostnames.  This is to include the normal
 * domain name character set plus:
 *  - underscores which are used in SRV records.
 *  - Forward slashes such as are used for classless in-addr.arpa
 *    delegation (CNAMEs)
 *  - Asterisks may be used for wildcard domains in CNAMEs as seen in the
 *    real world.
 * While RFC 2181 section 11 does state not to do validation,
 * that applies to servers, not clients.  Vulnerabilities have been
 * reported when this validation is not performed.  Security is more
 * important than edge-case compatibility (which is probably invalid
 * anyhow).
 * [A-Za-z0-9-*._/]
 */
#define ares_is_hostnamech(x)                                           \
  (ares_isalpha(x) || ares_isdigit(x) || ((unsigned char)(x)) == '-' || \
   ((unsigned char)(x)) == '.' || ((unsigned char)(x)) == '_' ||        \
   ((unsigned char)(x)) == '/' || ((unsigned char)(x)) == '*')


/*! Compare two strings (for sorting)
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \return < 0 if First String less than Second String,
 *            0 if First String equal to Second String,
 *          > 0 if First String greater than Second String
 */
CARES_EXTERN int ares_strcmp(const char *a, const char *b);

/*! Compare two strings up to specified length (for sorting)
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \param[in] n Length
 *  \return < 0 if First String less than Second String,
 *            0 if First String equal to Second String,
 *          > 0 if First String greater than Second String
 */
CARES_EXTERN int ares_strncmp(const char *a, const char *b, size_t n);


/*! Compare two strings in a case-insensitive manner (for sorting)
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \return < 0 if First String less than Second String,
 *            0 if First String equal to Second String,
 *          > 0 if First String greater than Second String
 */
CARES_EXTERN int ares_strcasecmp(const char *a, const char *b);

/*! Compare two strings in a case-insensitive manner up to specified length
 *  (for sorting)
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \param[in] n Length
 *  \return < 0 if First String less than Second String,
 *            0 if First String equal to Second String,
 *          > 0 if First String greater than Second String
 */
CARES_EXTERN int ares_strncasecmp(const char *a, const char *b, size_t n);

/*! Compare two strings for equality
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \return ARES_TRUE on match, or ARES_FALSE if no match
 */
CARES_EXTERN ares_bool_t ares_streq(const char *a, const char *b);

/*! Compare two strings for equality up to specified length
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \param[in] n Length
 *  \return ARES_TRUE on match, or ARES_FALSE if no match
 */
CARES_EXTERN ares_bool_t ares_streq_max(const char *a, const char *b, size_t n);

/*! Compare two strings for equality in a case insensitive manner
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \return ARES_TRUE on match, or ARES_FALSE if no match
 */
CARES_EXTERN ares_bool_t ares_strcaseeq(const char *a, const char *b);

/*! Compare two strings for equality up to specified length in a case
 *  insensitive manner
 *
 *  Treats NULL and "" strings as equivalent
 *
 *  \param[in] a First String
 *  \param[in] b Second String
 *  \param[in] n Length
 *  \return ARES_TRUE on match, or ARES_FALSE if no match
 */
CARES_EXTERN ares_bool_t ares_strcaseeq_max(const char *a, const char *b,
                                            size_t n);

/*! Determine if a string ends with a suffix, compared case-insensitively.
 *
 *  \param[in] str    String to check, NULL is treated as ""
 *  \param[in] suffix Suffix to look for, NULL is treated as ""
 *  \return ARES_TRUE if str ends with suffix, ARES_FALSE otherwise
 */
CARES_EXTERN ares_bool_t ares_str_caseendswith(const char *str,
                                               const char *suffix);

/*! Remove a suffix from the end of a string, in place, if the string ends
 *  with it.  The comparison is case-insensitive and folds ASCII only.
 *
 *  \param[in,out] str    NULL-terminated string to modify.  May be NULL.
 *  \param[in]     suffix Suffix to remove, including any leading separator
 *                        such as a dot.  NULL or "" never matches.
 *  \return ARES_TRUE if the suffix was found and removed, ARES_FALSE if
 *          \p str was left unchanged.
 */
CARES_EXTERN ares_bool_t ares_str_casestrip_suffix(char       *str,
                                                   const char *suffix);

/*! Match a DNS name presented in a certificate, such as a subjectAltName
 *  dNSName entry, against the name that is expected there (RFC 9525 section
 *  6.3).  The names are compared label by label, case-insensitively (ASCII
 *  only).  A "*" in the presented name is a wildcard only if it is the complete
 *  leftmost label and other labels follow.  It then stands for exactly one
 *  label.  Anywhere else it is an ordinary character, so a partial wildcard
 *  such as "d*.example.com" does not match "dot.example.com".
 *
 *  Only the syntax is looked at: "*.com" matches "example.com".  Names with an
 *  empty label never match, which includes a name with a trailing dot.
 *
 *  \param[in] presented Name from the certificate.  May be NULL.
 *  \param[in] reference Name that is expected, never taken as a wildcard.  May
 *                       be NULL.
 *  \return ARES_TRUE on match.  ARES_FALSE if there is no match, if either name
 *          is NULL, empty or not printable ASCII, or if out of memory.
 */
CARES_EXTERN ares_bool_t ares_str_dnsname_match(const char *presented,
                                                const char *reference);

/*! Append a string to the NULL-terminated string already in a fixed-size
 *  buffer, only if all of it fits.  Unlike a truncating copy, the
 *  destination is left unchanged when the result would not fit, so a
 *  caller never ends up with a partial value.
 *
 *  \param[in,out] dest      NULL-terminated string to append to.
 *  \param[in]     src       String to append.  NULL is treated as "".
 *  \param[in]     dest_size Total size of the \p dest buffer, including
 *                           the space already used.
 *  \return ARES_TRUE if \p src was appended, ARES_FALSE if it did not fit
 *          (or \p dest is NULL, or not terminated within \p dest_size).
 */
CARES_EXTERN ares_bool_t ares_str_append(char *dest, const char *src,
                                         size_t dest_size);

/*! Free a C array, each element in the array will be freed by the provided
 *  free function.  Both NULL-terminated arrays and known length arrays are
 *  supported.
 *
 *  \param[in] arrp     Array to be freed.
 *  \param[in] nmembers Number of members in the array, or SIZE_MAX for
 *                      NULL-terminated arrays
 *  \param[in] freefunc Function to call on each array member (e.g. ares_free)
 */
CARES_EXTERN void ares_free_array(void *arrp, size_t nmembers,
                                  void (*freefunc)(void *));

/*! Free the string held by an array member that is an allocated string
 *  (char *).  Meant as the ares_array_destructor_t of an ares_array_t of
 *  strings.
 *
 *  \param[in] member  Pointer to the array member, i.e. a char **
 */
CARES_EXTERN void ares_free_str_member(void *member);

#endif /* __ARES_STR_H */
