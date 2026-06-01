/*
 * Copyright 2021-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef CONSTRAINT_H
#define CONSTRAINT_H

#include <stdint.h>

typedef struct _constraint constraint_t;
typedef struct _constraint6 constraint6_t;
typedef uint32_t value_t;

constraint_t *constraint_init(value_t value);
void constraint_free(constraint_t *con);
void constraint_set(constraint_t *con, uint32_t prefix, int len, value_t value);
value_t constraint_lookup_ip(constraint_t *con, uint32_t address);
uint64_t constraint_count_ips(constraint_t *con, value_t value);
uint32_t constraint_lookup_index(constraint_t *con, uint64_t index, value_t value);
void constraint_paint_value(constraint_t *con, value_t value);

constraint6_t *constraint6_init(value_t value);
void constraint6_free(constraint6_t *con);
void constraint6_set(constraint6_t *con, uint8_t *prefix, int prefix_len, value_t value);
value_t constraint6_lookup_ip(constraint6_t *con, uint8_t *address, int prefix_len);
uint64_t constraint6_count_ips(constraint6_t *con, value_t value);
void constraint6_paint_value(constraint6_t *con, value_t value);

#endif // CONSTRAINT_H