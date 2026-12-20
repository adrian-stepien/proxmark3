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
// PM5 multi-mode launcher commands (firmware STANDALONE=PM5MULTI):
// list installed modes, show/change the active favourite slots, start a mode.
// Mode IDs are the firmware's STANDALONE= names and are fetched from the
// device, never kept in a client-side list. `favs` opens an interactive picker
// when run from the prompt, or lists the current assignments in one-shot use.
//-----------------------------------------------------------------------------

#include "cmdparser.h" // command_t
#include "cliparser.h"
#include "comms.h"
#include "commonutil.h"
#include "pm3line.h"
#include "util_posix.h"
#include "ui.h"
#include "pm3_cmd.h"
#include "cmdpm5modes.h"
#include <string.h>
#include <stddef.h>
#include <stdio.h>

static bool pm5_valid_id(const char *id) {
    for (size_t i = 0; i < STANDALONE_MODE_ID_MAX; i++) {
        if (!id[i])
            return true;
        if (id[i] < '!' || id[i] > '~')
            return false;
    }
    return false;
}

// Device log traffic must not keep the menu waiting for a missing reply.
static int pm5_modes_request(uint16_t cmd, uint8_t *data, size_t length, PacketResponseNG *resp) {
    clearCommandBuffer();
    SendCommandNG(cmd, data, length);
    if (WaitForResponseTimeoutNoExtend(cmd, resp, 2500)) {
        if (resp->status == PM3_ENOTIMPL || resp->status == PM3_EDEVNOTSUPP)
            PrintAndLogEx(ERR, "This PM5 firmware lacks the multi-mode launcher. Build with STANDALONE=PM5MULTI.");
        else if (resp->status == PM3_EFLASH)
            PrintAndLogEx(ERR, "The PM5 could not read or save favourites on flash.");
        return resp->status;
    }

    if (IsCommunicationThreadDead()) {
        PrintAndLogEx(ERR, "PM5 disconnected");
        return PM3_EIO;
    }
    // Older single-mode firmware only prints "unknown command".
    if (cmd == CMD_STANDALONE_MODES || cmd == CMD_STANDALONE_FAVS) {
        uint64_t token = msclock();
        clearCommandBuffer();
        SendCommandNG(CMD_PING, (uint8_t *)&token, sizeof(token));
        if (WaitForResponseTimeoutNoExtend(CMD_PING, resp, 750) &&
                PingReplyMatches(resp, (const uint8_t *)&token, sizeof(token))) {
            PrintAndLogEx(WARNING, "PM5 responds to ping but the launcher did not reply. Check that firmware was built with STANDALONE=PM5MULTI.");
            return PM3_ETIMEOUT;
        }
    }
    PrintAndLogEx(ERR, "No reply from the PM5. Check the connection or stop any running mode.");
    return PM3_ETIMEOUT;
}

// Fetch the firmware's mode list. Validates the reply length.
static int pm5_get_modes(standalone_modes_t *modes) {
    PacketResponseNG resp;
    int rc = pm5_modes_request(CMD_STANDALONE_MODES, NULL, 0, &resp);
    if (rc != PM3_SUCCESS)
        return rc;

    memset(modes, 0, sizeof(*modes));
    if (resp.length < sizeof(modes->count)) {
        PrintAndLogEx(ERR, "short reply from firmware (%u bytes)", resp.length);
        return PM3_EIO;
    }
    uint8_t count = resp.data.asBytes[0];
    if (count > STANDALONE_MODES_MAX) {
        PrintAndLogEx(ERR, "invalid mode count from firmware (%u)", count);
        return PM3_EIO;
    }
    // The payload must carry count full ID slots, not just the count byte.
    size_t required = offsetof(standalone_modes_t, ids) +
                      (size_t)count * sizeof(modes->ids[0]);
    if (resp.length < required) {
        PrintAndLogEx(ERR, "truncated mode list from firmware (%u bytes)", resp.length);
        return PM3_EIO;
    }
    memcpy(modes, resp.data.asBytes, required);
    if (modes->count == 0) {
        PrintAndLogEx(ERR, "No installed modes. Check that firmware was built with STANDALONE=PM5MULTI.");
        return PM3_ENOTIMPL;
    }
    for (int i = 0; i < modes->count; i++) {
        if (!modes->ids[i][0] || !pm5_valid_id(modes->ids[i])) {
            PrintAndLogEx(ERR, "invalid mode ID at position %d", i + 1);
            return PM3_EIO;
        }
    }
    return PM3_SUCCESS;
}

static int pm5_get_favs(pm5_favorites_t *favs) {
    PacketResponseNG resp;
    uint8_t version = PM5_FAV_VERSION;
    int rc = pm5_modes_request(CMD_STANDALONE_FAVS, &version, sizeof(version), &resp);
    if (rc != PM3_SUCCESS)
        return rc;
    if (resp.length == sizeof(*favs) && resp.data.asBytes[0] == version &&
            pm5_valid_slot_count(resp.data.asBytes[1])) {
        memcpy(favs, resp.data.asBytes, sizeof(*favs));
    } else {
        PrintAndLogEx(ERR, "Invalid PM5 favourites reply (%u bytes)", resp.length);
        return PM3_EIO;
    }
    for (int i = 0; i < PM5_FAV_MAX; i++) {
        if (!pm5_valid_id(favs->favs[i])) {
            PrintAndLogEx(ERR, "Invalid favourite ID in slot %d", i + 1);
            return PM3_EIO;
        }
    }
    return PM3_SUCCESS;
}

static int pm5_save(uint16_t cmd, void *request, size_t length, pm5_favorites_t *saved) {
    PacketResponseNG resp;
    int rc = pm5_modes_request(cmd, request, length, &resp);
    if (rc == PM3_EOPABORTED)
        PrintAndLogEx(WARNING, "Settings changed on the PM5. Check the current values before retrying.");
    else if (rc == PM3_EINVARG)
        PrintAndLogEx(ERR, "PM5 rejected the change (%d)", rc);
    if (rc != PM3_SUCCESS)
        return rc;
    rc = pm5_get_favs(saved);
    if (rc != PM3_SUCCESS)
        PrintAndLogEx(ERR, "Could not verify the change");
    return rc;
}

static int pm5_set_fav(int slot, const char *id, pm5_favorites_t *favs) {
    if (slot < 1 || slot > favs->active || strlen(id) >= STANDALONE_MODE_ID_MAX)
        return PM3_EINVARG;
    const char *original = favs->favs[slot - 1];
    if (strcmp(original, id) == 0) {
        PrintAndLogEx(INFO, "Slot %d unchanged", slot);
        return PM3_SUCCESS;
    }

    pm5_fav_update_t req = {0};
    req.change.slot = slot - 1;
    memcpy(req.change.id, id, strlen(id) + 1);
    req.active = favs->active;
    memcpy(req.previous, original, sizeof(req.previous));
    int rc = pm5_save(CMD_STANDALONE_FAV_SET, &req, sizeof(req), favs);
    if (rc != PM3_SUCCESS)
        return rc;
    if (strcmp(favs->favs[slot - 1], id) != 0) {
        PrintAndLogEx(ERR, "Slot %d did not match after saving", slot);
        return PM3_EIO;
    }
    PrintAndLogEx(SUCCESS, "Slot %d = %s", slot, id[0] ? id : "(empty)");
    return PM3_SUCCESS;
}

static int CmdModesList(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 modes list",
                  "List the standalone modes compiled into the firmware (PM5 with STANDALONE=PM5MULTI).",
                  "pm5 modes list");
    void *argtable[] = {arg_param_begin, arg_param_end};
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    standalone_modes_t modes;
    int rc = pm5_get_modes(&modes);
    if (rc != PM3_SUCCESS)
        return rc;

    PrintAndLogEx(SUCCESS, "%d mode(s) installed:", modes.count);
    for (int i = 0; i < modes.count; i++)
        PrintAndLogEx(NORMAL, "  %d. %s", i + 1, modes.ids[i]);
    return PM3_SUCCESS;
}

static bool pm5_interactive(void);
static int pm5_change_count(pm5_favorites_t *settings, uint8_t number);
static int pm5_pick_fav(const standalone_modes_t *modes, const pm5_favorites_t *favs,
                        uint64_t *slot, bool choosing_mode, const char **id);

static int CmdModesFavs(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 modes favs",
                  "Show or edit favourite slots (PM5 with STANDALONE=PM5MULTI). "
                  "At the prompt, run without options to open the editor. Outside the prompt, this lists the active slots.",
                  "pm5 modes favs                         -> show, or edit at the prompt\n"
                  "pm5 modes favs -s 2 -m HF_14ASNIFF   -> set slot 2\n"
                  "pm5 modes favs -s 2 --clear           -> clear slot 2\n"
                  "pm5 modes favs --interactive          -> open the picker");
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("s", "slot", "<n>", "active slot number"),
        arg_str0("m", "mode", "<id>", "mode ID, or empty string to clear"),
        arg_lit0(NULL, "clear", "clear the selected slot"),
        arg_lit0("i", "interactive", "open the picker even in one-shot mode"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool have_slot = arg_get_u64_count(ctx, 1) > 0;
    bool have_mode = arg_get_str(ctx, 2)->count > 0;
    bool clear = arg_get_lit(ctx, 3);
    bool force_interactive = arg_get_lit(ctx, 4);
    uint64_t slot = have_slot ? arg_get_u64(ctx, 1) : 1;
    int mlen = 0;
    char id[STANDALONE_MODE_ID_MAX] = {0};
    if (have_mode && CLIParamStrToBuf(arg_get_str(ctx, 2), (uint8_t *)id, sizeof(id), &mlen) != 0) {
        PrintAndLogEx(ERR, "mode ID too long (max %d chars)", (int)sizeof(id) - 1);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    if (have_slot && (slot < 1 || slot > PM5_FAV_MAX)) {
        PrintAndLogEx(ERR, "slot must be 1..%d", PM5_FAV_MAX);
        return PM3_EINVARG;
    }
    if (have_mode && clear) {
        PrintAndLogEx(ERR, "use -m <id> or --clear, not both");
        return PM3_EINVARG;
    }
    if ((have_mode || clear) && !have_slot) {
        PrintAndLogEx(ERR, "missing -s <slot>");
        return PM3_EINVARG;
    }
    if (force_interactive && (have_mode || clear)) {
        PrintAndLogEx(ERR, "--interactive cannot be combined with -m or --clear");
        return PM3_EINVARG;
    }
    bool picker = force_interactive || (!have_mode && !clear && pm5_interactive());
    if (force_interactive && (!g_session.stdinOnTTY || !g_session.stdoutOnTTY)) {
        PrintAndLogEx(ERR, "the interactive picker needs a terminal");
        return PM3_EINVARG;
    }
    if (have_slot && !have_mode && !clear && !picker) {
        PrintAndLogEx(ERR, "missing -m <id> or --clear (use --interactive for the picker)");
        return PM3_EINVARG;
    }

    pm5_favorites_t favs;
    int rc = pm5_get_favs(&favs);
    if (rc != PM3_SUCCESS)
        return rc;

    if (have_slot && slot > favs.active) {
        PrintAndLogEx(ERR, "slot must be 1..%u for this layout", favs.active);
        return PM3_EINVARG;
    }

    if (have_mode || clear)
        return pm5_set_fav(slot, clear ? "" : id, &favs);

    if (!picker) {
        PrintAndLogEx(SUCCESS, "Favourite slots (%u active)  |  pm5 modes slots to change", favs.active);
        for (int i = 0; i < favs.active; i++) {
            const char *fav = favs.favs[i];
            if (fav[0])
                PrintAndLogEx(NORMAL, "  slot %d: " _YELLOW_("%s"), i + 1, fav);
            else
                PrintAndLogEx(NORMAL, "  slot %d: (empty)", i + 1);
        }
        return PM3_SUCCESS;
    }

    standalone_modes_t modes;
    rc = pm5_get_modes(&modes);
    if (rc != PM3_SUCCESS)
        return rc;

    bool choosing_mode = have_slot;
    for (;;) {
        const char *chosen = NULL;
        rc = pm5_pick_fav(&modes, &favs, &slot, choosing_mode, &chosen);
        if (rc == PM3_SQUIT)
            return PM3_SUCCESS;
        if (rc != PM3_SUCCESS)
            return rc;
        if (chosen) {
            rc = pm5_set_fav(slot, chosen, &favs);
        } else {
            // S edits the layout, then returns to the current list of slots.
            rc = pm5_change_count(&favs, 0);
        }
        if (rc != PM3_SUCCESS)
            return rc;
        choosing_mode = false;
        if (slot > favs.active)
            slot = 1;
    }
}

//-----------------------------------------------------------------------------
// Interactive favourite picker. Two stages: slot, then mode list. The device
// queries happen before the terminal goes raw; the write happens after it is
// restored, so a cancel never touches the device.
//-----------------------------------------------------------------------------

// Index of the mode currently in a slot within the mode list (0 = clear).
static int pm5pick_current_mode(const standalone_modes_t *modes, const char *current) {
    if (!current[0])
        return 0;
    for (int i = 0; i < modes->count; i++) {
        if (strcmp(current, modes->ids[i]) == 0)
            return i + 1;
    }
    // A missing assignment must never default to clearing the slot.
    return -1;
}

static bool pm5_interactive(void) {
    return g_session.interactive_command && g_session.stdinOnTTY && g_session.stdoutOnTTY;
}

static bool pm5pick_begin(void) {
    if (pm3line_key_mode(true))
        return true;
    PrintAndLogEx(ERR, "cannot switch terminal to key mode");
    return false;
}

static int pm5pick_end(int rc) {
    fflush(stdout);
    if (pm3line_key_mode(false))
        return rc;
    PrintAndLogEx(ERR, "could not restore terminal settings");
    return PM3_ESOFT;
}

// Draw directly to the terminal so each arrow press stays out of the log.
static int pm5pick_key(int rows, int *cursor, int count) {
    fflush(stdout);
    int key = pm3line_read_key();
    if (g_session.supports_colors)
        printf("\r" _CURSOR_UP_ _CLR_EOS_, rows);
    if (key == 'q' || key == 'Q')
        return PM3LINE_ESC;

    if (key == PM3LINE_UP || key == PM3LINE_DOWN) {
        // An unavailable assignment starts on neither a mode nor Clear.
        if (*cursor < 0)
            *cursor = key == PM3LINE_UP ? count - 1 : 1;
        else
            *cursor = (*cursor + (key == PM3LINE_UP ? count - 1 : 1)) % count;
    }
    return key;
}

static int pm5_pick_count(uint8_t *count) {
    static const struct {
        uint8_t count;
        const char *label;
    } layouts[] = {
        {1, "Single    Run slot 1 directly"},
        {STANDALONE_FAV_SLOTS, "Classic   One LED per slot"},
        {PM5_FAV_MAX, "Extended  Binary LEDs (8 4 2 1)"},
    };
    int selected = 0;
    for (size_t i = 0; i < ARRAYLEN(layouts); i++)
        if (layouts[i].count == *count)
            selected = i;

    if (!pm5pick_begin())
        return PM3_ESOFT;
    for (;;) {
        printf("Button slots (currently %u)\n", *count);
        for (size_t i = 0; i < ARRAYLEN(layouts); i++)
            printf("  %c %2u  %s\n", selected == (int)i ? '>' : ' ', layouts[i].count, layouts[i].label);
        puts("Hidden favourites stay saved.");
        puts("Up/down move, Enter save, Esc/q cancel");
        int key = pm5pick_key(ARRAYLEN(layouts) + 3, &selected, ARRAYLEN(layouts));
        if (key == EOF)
            return pm5pick_end(PM3_EOPABORTED);
        if (key == PM3LINE_ESC)
            return pm5pick_end(PM3_SUCCESS);
        if (key == '\n') {
            *count = layouts[selected].count;
            return pm5pick_end(PM3_SUCCESS);
        }
    }
}

static int pm5_change_count(pm5_favorites_t *settings, uint8_t number) {
    pm5_button_slots_t req = {.previous = settings->active, .active = settings->active};
    int rc;
    if (!number) {
        rc = pm5_pick_count(&req.active);
        if (rc == PM3_EOPABORTED)
            PrintAndLogEx(INFO, "cancelled");
        if (rc != PM3_SUCCESS)
            return rc;
    } else {
        req.active = number;
    }
    if (req.active != req.previous) {
        rc = pm5_save(CMD_PM5_BUTTON_SLOTS, &req, sizeof(req), settings);
        if (rc != PM3_SUCCESS)
            return rc;
        if (settings->active != req.active) {
            PrintAndLogEx(ERR, "Button slot count did not match after saving");
            return PM3_EIO;
        }
    }
    return PM3_SUCCESS;
}

static int CmdModesSlots(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 modes slots",
                  "Choose how many favourites the PM5 button uses. Hidden slots stay saved.",
                  "pm5 modes slots          -> interactive picker\n"
                  "pm5 modes slots -n 1     -> launch slot 1 directly\n"
                  "pm5 modes slots -n 4     -> one LED per slot\n"
                  "pm5 modes slots -n 15    -> binary LEDs, A B C D = 8 4 2 1");
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("n", "count", "<1|4|15>", "active button slots"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    bool interactive = !arg_get_u64_count(ctx, 1);
    uint64_t number = interactive ? 0 : arg_get_u64(ctx, 1);
    CLIParserFree(ctx);
    if (interactive && !pm5_interactive()) {
        PrintAndLogEx(ERR, "Use -n 1, 4 or 15 outside the prompt");
        return PM3_EINVARG;
    }
    if (!interactive && (number > PM5_FAV_MAX || !pm5_valid_slot_count(number))) {
        PrintAndLogEx(ERR, "Choose 1, 4 or 15 button slots");
        return PM3_EINVARG;
    }
    pm5_favorites_t settings;
    int rc = pm5_get_favs(&settings);
    if (rc != PM3_SUCCESS)
        return rc;
    rc = pm5_change_count(&settings, number);
    if (rc != PM3_SUCCESS)
        return rc;
    PrintAndLogEx(SUCCESS, "Active button slots: %u", settings.active);
    if (settings.active == 1 && !settings.favs[0][0])
        PrintAndLogEx(INFO, "Slot 1 is empty. Assign it with 'pm5 modes favs -s 1 -m <id>'.");
    return PM3_SUCCESS;
}

static int pm5pick_slots(const pm5_favorites_t *favs, int slot, int tens) {
    if (tens >= 0)
        printf("PM5 favourite slots  |  Number: %d_\n", tens);
    else
        printf("PM5 favourite slots (%u active)\n", favs->active);
    for (int i = 0; i < favs->active; i++) {
        const char *id = favs->favs[i];
        printf("  %c %d   %s\n", i == slot ? '>' : ' ', i + 1, id[0] ? id : "(empty)");
    }
    puts(favs->active == PM5_FAV_MAX ? "Type 01-15 or use Up/down and Enter" : "Up/down move, Enter choose");
    puts("S change slot count, Esc/q exit");
    return favs->active + 3;
}

// Rows of the mode list visible at once.
#define PM5PICK_VIEWPORT 12

static int pm5pick_modes(const standalone_modes_t *modes, int slot, const char *current, int mode, int *top) {
    int total = modes->count + 1;
    if (mode < *top)
        *top = mode < 0 ? 0 : mode;
    if (mode >= *top + PM5PICK_VIEWPORT)
        *top = mode - PM5PICK_VIEWPORT + 1;
    int end = MIN(*top + PM5PICK_VIEWPORT, total);

    printf("PM5 favourite slot %d\n", slot + 1);
    printf("Current: %s\n", current[0] ? current : "(empty)");
    for (int i = *top; i < end; i++) {
        printf("  %c %s\n", i == mode ? '>' : ' ', i ? modes->ids[i - 1] : "(empty)");
    }
    if (mode < 0)
        puts("Mode unavailable. Pick a replacement.");
    else
        printf("%d/%d\n", mode + 1, total);
    puts("Up/down move, 0 for empty, Enter save");
    puts("Left back, Esc/q exit");
    return end - *top + 5;
}

// On success *id is the chosen ID, "" to clear, or NULL to edit the layout.
// Esc/q exits the editor. Never writes to the device.
static int pm5_pick_fav(const standalone_modes_t *modes, const pm5_favorites_t *favs,
                        uint64_t *slot, bool choosing_mode, const char **id) {
    if (!pm5pick_begin())
        return PM3_ESOFT;

    int rc = PM3_EOPABORTED;
    int selected = (int)*slot - 1;
    // Highlight the current assignment if installed.
    int mode = pm5pick_current_mode(modes, favs->favs[selected]);
    int top = 0;
    int tens = -1;
    for (;;) {
        int rows = choosing_mode ? pm5pick_modes(modes, selected, favs->favs[selected], mode, &top)
                   : pm5pick_slots(favs, selected, tens);
        int key = pm5pick_key(rows, choosing_mode ? &mode : &selected, choosing_mode ? modes->count + 1 : favs->active);
        if (key == EOF)
            break;
        if (key == PM3LINE_ESC)
            return pm5pick_end(PM3_SQUIT);
        bool enter = key == '\n';
        if (key == PM3LINE_UP || key == PM3LINE_DOWN) {
            tens = -1;
        } else if (!choosing_mode) {
            if (key == 's' || key == 'S') {
                *slot = selected + 1;
                *id = NULL;
                rc = PM3_SUCCESS;
                break;
            }
            // A digit picks the slot and enters the mode stage at once.
            // In extended mode 0 and 1 can start a two-digit slot number.
            if (key >= '0' && key <= '9') {
                int digit = key - '0';
                if (favs->active == PM5_FAV_MAX && tens < 0 && digit < 2) {
                    tens = digit;
                    selected = 0;
                    continue;
                }
                int number = tens < 0 ? digit : tens * 10 + digit;
                tens = -1;
                if (!number || number > favs->active)
                    continue;
                selected = number - 1;
            } else if (!enter && key != PM3LINE_RIGHT) {
                continue;
            }
            tens = -1;
            choosing_mode = true;
            mode = pm5pick_current_mode(modes, favs->favs[selected]);
            top = 0;
        } else if (key == PM3LINE_LEFT) {
            choosing_mode = false;
        } else if (key == '0') {
            mode = 0;
        } else if (enter && mode >= 0) {
            *slot = selected + 1;
            *id = mode ? modes->ids[mode - 1] : "";
            rc = PM3_SUCCESS;
            break;
        }
    }

    return pm5pick_end(rc);
}

static int CmdModesStart(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "pm5 modes start",
                  "Start a standalone mode on the device by its listed ID.",
                  "pm5 modes start HF_14ASNIFF\n"
                  "pm5 modes start HF_UNISNIFF -i 14b");
    void *argtable[] = {
        arg_param_begin,
        arg_str1(NULL, NULL, "<id>", "mode ID as listed by 'pm5 modes list'"),
        arg_str0("i", "input", "<str>", "mode-specific input (e.g. unisniff protocol)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    int idlen = 0, ilen = 0;
    char id[STANDALONE_MODE_ID_MAX] = {0};
    char input[STANDALONE_MODE_ID_MAX] = {0};
    if (CLIParamStrToBuf(arg_get_str(ctx, 1), (uint8_t *)id, sizeof(id), &idlen) != 0) {
        PrintAndLogEx(ERR, "mode ID too long (max %d chars)", (int)sizeof(id) - 1);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    if (CLIParamStrToBuf(arg_get_str(ctx, 2), (uint8_t *)input, sizeof(input), &ilen) != 0) {
        PrintAndLogEx(ERR, "input too long (max %d chars)", (int)sizeof(input) - 1);
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    CLIParserFree(ctx);

    standalone_modes_t modes;
    int rc = pm5_get_modes(&modes);
    if (rc != PM3_SUCCESS)
        return rc;

    pm5_standalone_start_t req = {0};
    memcpy(req.id, id, sizeof(req.id));
    memcpy(req.input, input, sizeof(req.input));

    clearCommandBuffer();
    SendCommandNG(CMD_PM5_STANDALONE_START, (uint8_t *)&req, sizeof(req));
    // The firmware replies on exit. A timeout alone cannot confirm a start.
    PacketResponseNG resp;
    if (WaitForResponseTimeoutNoExtend(CMD_PM5_STANDALONE_START, &resp, 10000) == false) {
        if (IsCommunicationThreadDead()) {
            PrintAndLogEx(ERR, "device disconnected while starting '%s'", id);
            return PM3_EIO;
        }
        PrintAndLogEx(WARNING, "No completion reply for '%s'. It may still be running on the PM5.", id);
        return PM3_ETIMEOUT;
    }
    return resp.status;
}

static int CmdHelpModes(const char *Cmd);

static command_t Pm5ModesCommandTable[] = {
    {"help",    CmdHelpModes,  AlwaysAvailable, "This help"},
    {"list",    CmdModesList,  IfPm5,           "List the standalone modes compiled into the firmware"},
    {"favs",    CmdModesFavs,  IfPm5,           "Show or edit favourite slots"},
    {"slots",   CmdModesSlots,  IfPm5,          "Choose 1, 4 or 15 active button slots"},
    {"start",   CmdModesStart, IfPm5,           "Start a mode by its listed ID"},
    {NULL, NULL, 0, NULL}
};

static int CmdHelpModes(const char *Cmd) {
    CmdsHelp(Pm5ModesCommandTable);
    return PM3_SUCCESS;
}

int CmdPm5Modes(const char *Cmd) {
    return CmdsParse(Pm5ModesCommandTable, Cmd);
}
