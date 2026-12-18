//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// StandAlone Mod header file
//-----------------------------------------------------------------------------

#ifndef __STANDALONE_H
#define __STANDALONE_H

#include <stdbool.h>
#include "pm3_cmd.h"

void RunMod(void);
void ModInfo(void);
#ifdef WITH_STANDALONE_PM5MULTI
bool RunPm5Multi(bool arg_is_string);
bool RunPm5MultiStart(const char *id, const char *input);
// Compiled-in mode IDs, owned by pm5multi.c.
extern int pm5multi_num_modes;
extern const char *pm5multi_mode_id(int i);
// Load the favourite slots from SPIFFS, mapping legacy short names in memory.
// PM3_SUCCESS, or PM3_EFLASH on a mount/read error.
int pm5multi_favs_load(pm5_favorites_t *settings);
// Set one slot ("" clears). Legacy callers pass NULL for update.
int pm5multi_fav_set(const standalone_fav_set_t *change, const pm5_fav_update_t *update);
int pm5multi_set_count(const pm5_button_slots_t *request);
#endif

#endif /* __STANDALONE_H */
