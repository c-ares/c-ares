/* MIT License
 *
 * Copyright (c) 2023 Brad House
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
#include "ares_private.h"
#include "ares_slist.h"

/* SkipList implementation */

#define ARES__SLIST_SMALL_MAX_LEVELS 4
#define ARES__SLIST_FLAT_NODES       4

/* The bottom link lives in the node. Each promoted link points down to
 * the same node's link on the next lower level. The heads form a tower
 * too, with a NULL owner, so every real link has a predecessor. */
typedef struct ares_slist_link {
  struct ares_slist_link *prev;
  struct ares_slist_link *next;
  struct ares_slist_link *down;
  ares_slist_node_t      *node;
} ares_slist_link_t;

struct ares_slist {
  ares_rand_state        *rand_state;
  ares_uint64_t           rand_data;
  size_t                  rand_bits;
  ares_slist_link_t       base;
  ares_slist_link_t      *top;
  size_t                  levels;
  ares_slist_node_t      *tail;
  ares_slist_cmp_t        cmp;
  ares_slist_destructor_t destruct;
  size_t                  cnt;
};

struct ares_slist_node {
  void              *data;
  ares_slist_t      *parent;
  ares_slist_link_t  base;
  ares_slist_link_t *top;
};

static void ares_slist_drop_levels(ares_slist_link_t       *top,
                                   const ares_slist_link_t *keep)
{
  while (top != keep) {
    ares_slist_link_t *link = top;
    top                     = link->down;
    ares_free(link);
  }
}

/* Build a tower before publishing any links into the list. */
static ares_slist_link_t *ares_slist_add_levels(ares_slist_link_t *base,
                                                size_t             count)
{
  ares_slist_link_t *top = base;
  while (count > 0) {
    ares_slist_link_t *link = ares_malloc_zero(sizeof(*link));
    if (link == NULL) {
      ares_slist_drop_levels(top, base);
      return NULL;
    }
    link->down = top;
    link->node = base->node;
    top        = link;
    count--;
  }
  return top;
}

ares_slist_t *ares_slist_create(ares_rand_state        *rand_state,
                                ares_slist_cmp_t        cmp,
                                ares_slist_destructor_t destruct)
{
  ares_slist_t *list;

  if (rand_state == NULL || cmp == NULL) {
    return NULL;
  }

  list = ares_malloc_zero(sizeof(*list));
  if (list == NULL) {
    return NULL;
  }

  list->rand_state = rand_state;
  list->cmp        = cmp;
  list->destruct   = destruct;
  list->top        = &list->base;
  list->levels     = 1;
  return list;
}

/* Promote with probability 1/4 (Pugh, A Skip List Cookbook). Most nodes
 * need only the embedded link. Consume two bits per promotion decision. */
static ares_bool_t ares_slist_promote(ares_slist_t *list)
{
  ares_bool_t result;
  if (list->rand_bits == 0) {
    ares_rand_bytes(list->rand_state, (unsigned char *)&list->rand_data,
                    sizeof(list->rand_data));
    list->rand_bits = sizeof(list->rand_data) * 8;
  }

  result            = ((list->rand_data & 3) == 0) ? ARES_TRUE : ARES_FALSE;
  list->rand_data >>= 2;
  list->rand_bits  -= 2;
  return result;
}

void ares_slist_replace_destructor(ares_slist_t           *list,
                                   ares_slist_destructor_t destruct)
{
  if (list == NULL) {
    return;
  }

  list->destruct = destruct;
}

static size_t ares_slist_calc_level(ares_slist_t *list)
{
  size_t max_level = ARES__SLIST_SMALL_MAX_LEVELS;
  size_t level;

  /* A shortcut isn't worth allocating for the first four nodes. */
  if (list->cnt < ARES__SLIST_FLAT_NODES) {
    return 1;
  }

  /* With one promotion in four, cap the height at ceil(log4(cnt + 1)).
   * Keep the previous high-water mark and allow small lists four levels. */
  if (list->cnt >= (1U << (2 * ARES__SLIST_SMALL_MAX_LEVELS))) {
    max_level = (ares_log2(ares_round_up_pow2(list->cnt + 1)) + 1) / 2;
  }
  if (list->levels > max_level) {
    max_level = list->levels;
  }

  for (level = 1; level < max_level && ares_slist_promote(list); level++)
    ;

  return level;
}

/* Stop before an equal key. Ties are returned newest first. */
static ares_slist_link_t *ares_slist_predecessor(const ares_slist_t *list,
                                                 ares_slist_link_t  *left,
                                                 const void         *val)
{
  while (left->next != NULL && list->cmp(val, left->next->node->data) > 0) {
    left = left->next;
  }
  return left;
}

static void ares_slist_node_push(ares_slist_node_t *node, size_t height)
{
  ares_slist_t      *list = node->parent;
  ares_slist_link_t *left = list->top;
  ares_slist_link_t *link = node->top;
  size_t             level;

  for (level = list->levels; level > 0; level--) {
    left = ares_slist_predecessor(list, left, node->data);
    if (level <= height) {
      link->prev = left;
      link->next = left->next;
      left->next = link;
      if (link->next != NULL) {
        link->next->prev = link;
      } else if (level == 1) {
        list->tail = node;
      }
      link = link->down;
    }
    left = left->down;
  }
}

ares_slist_node_t *ares_slist_insert(ares_slist_t *list, void *val)
{
  ares_slist_node_t *node;
  size_t             levels;

  if (list == NULL || val == NULL) {
    return NULL;
  }
  node = ares_malloc_zero(sizeof(*node));
  if (node == NULL) {
    return NULL;
  }
  node->data      = val;
  node->parent    = list;
  node->base.node = node;

  levels    = ares_slist_calc_level(list);
  node->top = ares_slist_add_levels(&node->base, levels - 1);
  if (node->top == NULL) {
    ares_free(node);
    return NULL;
  }
  if (levels > list->levels) {
    ares_slist_link_t *top =
      ares_slist_add_levels(list->top, levels - list->levels);
    if (top == NULL) {
      ares_slist_drop_levels(node->top, &node->base);
      ares_free(node);
      return NULL;
    }
    list->top    = top;
    list->levels = levels;
  }

  ares_slist_node_push(node, levels);
  list->cnt++;
  return node;
}

static size_t ares_slist_node_pop(ares_slist_node_t *node)
{
  ares_slist_link_t *link;
  size_t             height = 0;

  for (link = node->top; link != NULL; link = link->down) {
    link->prev->next = link->next;
    if (link->next != NULL) {
      link->next->prev = link->prev;
    } else if (link == &node->base) {
      node->parent->tail = link->prev->node;
    }
    height++;
  }
  return height;
}

void *ares_slist_node_claim(ares_slist_node_t *node)
{
  ares_slist_t *list;
  void         *val;

  if (node == NULL) {
    return NULL;
  }

  list = node->parent;
  val  = node->data;

  ares_slist_node_pop(node);

  ares_slist_drop_levels(node->top, &node->base);
  ares_free(node);

  list->cnt--;

  return val;
}

void ares_slist_node_reinsert(ares_slist_node_t *node)
{
  size_t height;

  if (node == NULL) {
    return;
  }
  height = ares_slist_node_pop(node);
  ares_slist_node_push(node, height);
}

ares_slist_node_t *ares_slist_node_find(const ares_slist_t *list,
                                        const void         *val)
{
  ares_slist_link_t *left;

  if (list == NULL || val == NULL) {
    return NULL;
  }
  left = list->top;
  while (left->down != NULL) {
    left = ares_slist_predecessor(list, left, val)->down;
  }

  /* Only the bottom level contains every duplicate. Compare each key
   * once and stop at the first match or larger key. */
  while (left->next != NULL) {
    ares_slist_node_t *node = left->next->node;
    int                cmp  = list->cmp(val, node->data);
    if (cmp <= 0) {
      return cmp == 0 ? node : NULL;
    }
    left = left->next;
  }
  return NULL;
}

ares_slist_node_t *ares_slist_node_first(const ares_slist_t *list)
{
  if (list == NULL) {
    return NULL;
  }

  return list->base.next == NULL ? NULL : list->base.next->node;
}

ares_slist_node_t *ares_slist_node_last(const ares_slist_t *list)
{
  if (list == NULL) {
    return NULL;
  }
  return list->tail;
}

ares_slist_node_t *ares_slist_node_next(const ares_slist_node_t *node)
{
  if (node == NULL) {
    return NULL;
  }
  return node->base.next == NULL ? NULL : node->base.next->node;
}

ares_slist_node_t *ares_slist_node_prev(const ares_slist_node_t *node)
{
  if (node == NULL) {
    return NULL;
  }
  return node->base.prev->node;
}

void *ares_slist_node_val(ares_slist_node_t *node)
{
  if (node == NULL) {
    return NULL;
  }

  return node->data;
}

size_t ares_slist_len(const ares_slist_t *list)
{
  if (list == NULL) {
    return 0;
  }
  return list->cnt;
}

ares_slist_t *ares_slist_node_parent(ares_slist_node_t *node)
{
  if (node == NULL) {
    return NULL;
  }
  return node->parent;
}

void *ares_slist_first_val(const ares_slist_t *list)
{
  return ares_slist_node_val(ares_slist_node_first(list));
}

void *ares_slist_last_val(const ares_slist_t *list)
{
  return ares_slist_node_val(ares_slist_node_last(list));
}

void ares_slist_node_destroy(ares_slist_node_t *node)
{
  ares_slist_destructor_t destruct;
  void                   *val;

  if (node == NULL) {
    return;
  }

  destruct = node->parent->destruct;
  val      = ares_slist_node_claim(node);

  if (val != NULL && destruct != NULL) {
    destruct(val);
  }
}

void ares_slist_destroy(ares_slist_t *list)
{
  ares_slist_node_t *node;

  if (list == NULL) {
    return;
  }

  while ((node = ares_slist_node_first(list)) != NULL) {
    ares_slist_node_destroy(node);
  }

  ares_slist_drop_levels(list->top, &list->base);
  ares_free(list);
}
