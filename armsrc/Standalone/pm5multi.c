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
// PM5 multi-mode launcher with 1, 4 or 15 active favourites
//-----------------------------------------------------------------------------
#include "standalone.h"
#include "proxmark3_arm.h"
#include "appmain.h"
#include "fpga_apis.h"
#include "fpga_loader.h"
#include "ticks_apis.h"
#include "util.h"
#include "dbprint.h"
#include "spiffs.h"
#ifdef PM5
#include "rgb_apis.h"
#include "pm5_power.h"
#endif
#ifdef WITH_PM5_PWR_LED
#include "rgb_indicator.h"
#endif

/*
 * Combines the standalone modes into one PM5 image, selectable from the
 * device button or remotely via CMD_STANDALONE / CMD_PM5_STANDALONE_START.
 * All 15 slots survive layout changes. Single runs slot 1 without a menu.
 *
 * Button map (menu):
 *   single click  next entry (wraps; entry 0 is "Back")
 *   hold          start the slot's mode, or leave the menu on "Back"
 *
 * Back = all off. Classic uses D through A, extended uses binary ABCD.
 *
 * While a mode runs from the menu, the menu resumes when the mode returns.
 */

#include "dankarmulti.h"

// Mode IDs are the firmware's STANDALONE= names, verbatim.
#define MODE_NAME LF_EM4100EMUL
#define MODE_FILE "lf_em4100emul.c"
#include "dankarmulti.h"
#define MODE_NAME LF_EM4100RSWB
#define MODE_FILE "lf_em4100rswb.c"
#include "dankarmulti.h"
#define MODE_NAME LF_EM4100RSWW
#define MODE_FILE "lf_em4100rsww.c"
#include "dankarmulti.h"
#define MODE_NAME LF_EM4100RWC
#define MODE_FILE "lf_em4100rwc.c"
#include "dankarmulti.h"
#define MODE_NAME LF_HIDBRUTE
#define MODE_FILE "lf_hidbrute.c"
#include "dankarmulti.h"
#define MODE_NAME LF_HIDFCBRUTE
#define MODE_FILE "lf_hidfcbrute.c"
#include "dankarmulti.h"
#define MODE_NAME LF_ICEHID
#define MODE_FILE "lf_icehid.c"
#include "dankarmulti.h"
#define MODE_NAME LF_MULTIHID
#define MODE_FILE "lf_multihid.c"
#include "dankarmulti.h"
#define MODE_NAME LF_NEDAP_SIM
#define MODE_FILE "lf_nedap_sim.c"
#include "dankarmulti.h"
#define MODE_NAME LF_NEXID
#define MODE_FILE "lf_nexid.c"
#include "dankarmulti.h"
#define MODE_NAME LF_PROXBRUTE
#define MODE_FILE "lf_proxbrute.c"
#include "dankarmulti.h"
#define MODE_NAME LF_PROX2BRUTE
#define MODE_FILE "lf_prox2brute.c"
#include "dankarmulti.h"
#define MODE_NAME LF_SAMYRUN
#define MODE_FILE "lf_samyrun.c"
#include "dankarmulti.h"
#define MODE_NAME LF_THAREXDE
#define MODE_FILE "lf_tharexde.c"
#include "dankarmulti.h"
#define MODE_NAME HF_14ASNIFF
#define MODE_FILE "hf_14asniff.c"
#include "dankarmulti.h"
#define MODE_NAME HF_14BSNIFF
#define MODE_FILE "hf_14bsniff.c"
#include "dankarmulti.h"
#define MODE_NAME HF_15SIM
#define MODE_FILE "hf_15sim.c"
#include "dankarmulti.h"
#define MODE_NAME HF_15SNIFF
#define MODE_FILE "hf_15sniff.c"
#include "dankarmulti.h"
#define MODE_NAME HF_AVEFUL
#define MODE_FILE "hf_aveful.c"
#include "dankarmulti.h"
#define MODE_NAME HF_BOG
#define MODE_FILE "hf_bog.c"
#include "dankarmulti.h"
#define MODE_NAME HF_COLIN
#define MODE_FILE "hf_colin.c"
#include "dankarmulti.h"
#define MODE_NAME HF_CRAFTBYTE
#define MODE_FILE "hf_craftbyte.c"
#include "dankarmulti.h"
#define MODE_NAME HF_DOEGOX_AUTH0
#define MODE_FILE "hf_doegox_auth0.c"
#include "dankarmulti.h"
#define MODE_NAME HF_DOEGOX_COMMIT
#define MODE_FILE "hf_doegox_commit.c"
#include "dankarmulti.h"
#define MODE_NAME HF_EMVPNG
#define MODE_FILE "hf_emvpng.c"
#include "dankarmulti.h"
#define MODE_NAME HF_ICECLASS
#define MODE_FILE "hf_iceclass.c"
#include "dankarmulti.h"
#define MODE_NAME HF_LEGIC
#define MODE_FILE "hf_legic.c"
#include "dankarmulti.h"
#define MODE_NAME HF_LEGIC_RDV4
#define MODE_FILE "hf_legic_rdv4.c"
#include "dankarmulti.h"
#define MODE_NAME HF_LEGICSIM
#define MODE_FILE "hf_legicsim.c"
#include "dankarmulti.h"
#define MODE_NAME HF_MATTYRUN
#define MODE_FILE "hf_mattyrun.c"
#include "dankarmulti.h"
#define MODE_NAME HF_MFCSIM
#define MODE_FILE "hf_mfcsim.c"
#include "dankarmulti.h"
#define MODE_NAME HF_MSDSAL
#define MODE_FILE "hf_msdsal.c"
#include "dankarmulti.h"
#define MODE_NAME HF_ST25_TEAROFF
#define MODE_FILE "hf_st25_tearoff.c"
#include "dankarmulti.h"
#define MODE_NAME HF_TCPRST
#define MODE_FILE "hf_tcprst.c"
#include "dankarmulti.h"
#define MODE_NAME HF_TMUDFORD
#define MODE_FILE "hf_tmudford.c"
#include "dankarmulti.h"
#define MODE_NAME HF_UNISNIFF
#define MODE_FILE "hf_unisniff.c"
#include "dankarmulti.h"
#define MODE_NAME HF_YOUNG
#define MODE_FILE "hf_young.c"
#include "dankarmulti.h"

START_MODE_LIST
ADD_MODE(LF_EM4100EMUL)
ADD_MODE(LF_EM4100RSWB)
ADD_MODE(LF_EM4100RSWW)
ADD_MODE(LF_EM4100RWC)
ADD_MODE(LF_HIDBRUTE)
ADD_MODE(LF_HIDFCBRUTE)
ADD_MODE(LF_ICEHID)
ADD_MODE(LF_MULTIHID)
ADD_MODE(LF_NEDAP_SIM)
ADD_MODE(LF_NEXID)
ADD_MODE(LF_PROXBRUTE)
ADD_MODE(LF_PROX2BRUTE)
ADD_MODE(LF_SAMYRUN)
ADD_MODE(LF_THAREXDE)
ADD_MODE(HF_14ASNIFF)
ADD_MODE(HF_14BSNIFF)
ADD_MODE(HF_15SIM)
ADD_MODE(HF_15SNIFF)
ADD_MODE(HF_AVEFUL)
ADD_MODE(HF_BOG)
ADD_MODE(HF_COLIN)
ADD_MODE(HF_CRAFTBYTE)
ADD_MODE(HF_DOEGOX_AUTH0)
ADD_MODE(HF_DOEGOX_COMMIT)
ADD_MODE(HF_EMVPNG)
ADD_MODE(HF_ICECLASS)
ADD_MODE(HF_LEGIC)
ADD_MODE(HF_LEGIC_RDV4)
ADD_MODE(HF_LEGICSIM)
ADD_MODE(HF_MATTYRUN)
ADD_MODE(HF_MFCSIM)
ADD_MODE(HF_MSDSAL)
ADD_MODE(HF_ST25_TEAROFF)
ADD_MODE(HF_TCPRST)
ADD_MODE(HF_TMUDFORD)
ADD_MODE(HF_UNISNIFF)
ADD_MODE(HF_YOUNG)
END_MODE_LIST

// The CMD_STANDALONE_MODES reply is a fixed-size wire struct, so a 38th mode
// would still run but be invisible to the client picker. NUM_MODES is not a
// constant expression here (ARRAYLEN on a pointer array), so use the array.
typedef char pm5multi_mode_count_fits[(ARRAYLEN(mode_list) <= STANDALONE_MODES_MAX) ? 1 : -1];

// The compiled-in mode IDs, for the CMD_STANDALONE_MODES and FAV_SET
// handlers in appmain.c. Single source of truth: mode_list above.
int pm5multi_num_modes = NUM_MODES;
const char *pm5multi_mode_id(int i) { return mode_list[i]->name; }

// The first four slots live in pm5favs.conf; extra slots live in pm5extra.conf.
// Changing the button layout writes only the count, never either bank of assignments.
#define PM5_EXTRA_FILE "pm5extra.conf"
#define PM5_COUNT_FILE "pm5slots.conf"
#define PM5_EXTRA_SIZE ((PM5_FAV_MAX - STANDALONE_FAV_SLOTS) * STANDALONE_MODE_ID_MAX)

static int read_settings_file(const char *name, void *data, size_t size) {
    // A stat error other than "not found" must not turn into empty slots.
    int st = spiffs_file_status(name);
    if (st == SPIFFS_ERR_NOT_FOUND)
        return PM3_SUCCESS;
    if (st != SPIFFS_OK || size_in_spiffs(name) != size)
        return PM3_EFLASH;
    rdv40_spiffs_read(name, data, size, RDV40_SPIFFS_SAFETY_SAFE);
    // The return value is the mount-change flag; the read result is here.
    return rdv40_spiffs_op_status() == SPIFFS_OK ? PM3_SUCCESS : PM3_EFLASH;
}

static int write_settings_file(const char *name, const void *data, size_t size) {
    rdv40_spiffs_write(name, data, size, RDV40_SPIFFS_SAFETY_SAFE);
    return rdv40_spiffs_op_status() == SPIFFS_OK ? PM3_SUCCESS : PM3_EFLASH;
}

static bool terminated_id(const char *id) {
    for (size_t i = 0; i < STANDALONE_MODE_ID_MAX; i++) {
        if (id[i] == 0)
            return true;
    }
    return false;
}

int pm5multi_favs_load(pm5_favorites_t *settings) {
    memset(settings, 0, sizeof(*settings));
    settings->version = PM5_FAV_VERSION;
    settings->active = STANDALONE_FAV_SLOTS;
    rdv40_spiffs_lazy_mount();
    if (read_settings_file(PM5_COUNT_FILE, &settings->active, 1) != PM3_SUCCESS ||
            !pm5_valid_slot_count(settings->active))
        return PM3_EFLASH;

    int st = spiffs_file_status(PM5MULTI_FAV_FILE);
    if (st == SPIFFS_OK) {
        if (size_in_spiffs(PM5MULTI_FAV_FILE) != sizeof(standalone_favs_t))
            return PM3_EFLASH;
        rdv40_spiffs_read(PM5MULTI_FAV_FILE, (uint8_t *)settings->favs,
                          sizeof(standalone_favs_t), RDV40_SPIFFS_SAFETY_SAFE);
        if (rdv40_spiffs_op_status() != SPIFFS_OK)
            return PM3_EFLASH;
    } else if (st != SPIFFS_ERR_NOT_FOUND) {
        return PM3_EFLASH;
    }
    if (read_settings_file(PM5_EXTRA_FILE, settings->favs[STANDALONE_FAV_SLOTS], PM5_EXTRA_SIZE) != PM3_SUCCESS)
        return PM3_EFLASH;

    for (int i = 0; i < PM5_FAV_MAX; i++) {
        if (!terminated_id(settings->favs[i]))
            return PM3_EFLASH;
    }
    return PM3_SUCCESS;
}

int pm5multi_set_count(const pm5_button_slots_t *request) {
    if (!pm5_valid_slot_count(request->active))
        return PM3_EINVARG;
    pm5_favorites_t settings;
    int rc = pm5multi_favs_load(&settings);
    if (rc != PM3_SUCCESS)
        return rc;
    if (settings.active != request->previous)
        return PM3_EOPABORTED;
    if (settings.active == request->active)
        return PM3_SUCCESS;
    return write_settings_file(PM5_COUNT_FILE, &request->active, 1);
}

int pm5multi_fav_set(const standalone_fav_set_t *change, const pm5_fav_update_t *update) {
    unsigned slot = change->slot;
    if (slot >= (update ? PM5_FAV_MAX : STANDALONE_FAV_SLOTS) ||
            !terminated_id(change->id))
        return PM3_EINVARG;
    // ID must be NUL-terminated and either empty or a known mode.
    if (change->id[0]) {
        int i = 0;
        while (i < NUM_MODES && strcmp(change->id, mode_list[i]->name) != 0)
            i++;
        if (i == NUM_MODES)
            return PM3_EINVARG;
    }

    pm5_favorites_t settings;
    int rc = pm5multi_favs_load(&settings);
    if (rc != PM3_SUCCESS)
        return rc;
    char *current = settings.favs[slot];
    if (update && (update->active != settings.active || slot >= settings.active ||
                   !terminated_id(update->previous) || strcmp(current, update->previous) != 0))
        return PM3_EOPABORTED;
    if (strcmp(current, change->id) == 0)
        return PM3_SUCCESS;

    memset(current, 0, STANDALONE_MODE_ID_MAX);
    strcpy(current, change->id);
    if (slot < STANDALONE_FAV_SLOTS)
        return write_settings_file(PM5MULTI_FAV_FILE, settings.favs, sizeof(standalone_favs_t));
    return write_settings_file(PM5_EXTRA_FILE, settings.favs[STANDALONE_FAV_SLOTS], PM5_EXTRA_SIZE);
}

// Run a mode by ID. Returns false if the ID is unknown. `input` is an
// optional mode-specific input string placed in BigBuf for the mode to read
// (e.g. unisniff's protocol); NULL or empty clears BigBuf so the mode uses
// its default.
static bool run_mode_by_id(const char *id, const char *input) {
    for (int i = 0; i < NUM_MODES; i++) {
        if (strcmp(id, mode_list[i]->name) == 0) {
            uint8_t *bb = BigBuf_get_EM_addr();
            bb[0] = 0;
            if (input && input[0]) {
                size_t len = strlen(input);
                if (len >= STANDALONE_MODE_ID_MAX)
                    len = STANDALONE_MODE_ID_MAX - 1;
                memcpy(bb, input, len);
                bb[len] = 0;
            }
            Dbprintf("Starting selected mode ('%s')", id);
            mode_list[i]->run();
            Dbprintf("Exited from selected mode");
            return true;
        }
    }
    return false;
}

// Back is all off. Named LEDs keep D as the low bit despite the reversed
// hardware masks (A=1..D=8).
static void update_entry(int idx, int active) {
    unsigned bits = idx;
    if (idx && active == STANDALONE_FAV_SLOTS)
        bits = 1U << (idx - 1);
    LEDsoff();
    if (bits & 1) {
        LED_D_ON();
    }
    if (bits & 2) {
        LED_C_ON();
    }
    if (bits & 4) {
        LED_B_ON();
    }
    if (bits & 8) {
        LED_A_ON();
    }
}

void ModInfo(void) {
    DbpString("  PM5 multi-mode launcher with favourites");
}

// Antenna RGB: blue while the launcher menu is up, red while a mode runs,
// off when the launcher exits. Only PM5 has the RGB. The I2C bit-bang timing
// assumes the full core clock, so boost around the writes (as rgb_indicator
// does), and claim the LED from the battery indicator while the menu is up.
static void rgb_set(uint8_t r, uint8_t g, uint8_t b) {
#ifdef PM5
    pm5_power_boost();
    RgbLedSet(r, g, b);
    pm5_power_unboost();
#endif
}

static void rgb_menu(void) {
#ifdef WITH_PM5_PWR_LED
    rgb_indicator_set_external(true);
#endif
    rgb_set(0, 0, 255);
}

static void rgb_mode(void) {
    rgb_set(255, 0, 0);
}

static void rgb_off(void) {
#ifdef WITH_PM5_PWR_LED
    rgb_indicator_set_external(false); // hand back to the battery indicator
#endif
    rgb_set(0, 0, 0);
}

// Remote entry point for the existing CMD_STANDALONE path ("hw standalone"):
// BigBuf holds either the default arg byte, a numeric arg (mlen==0, e.g.
// "hw standalone -a 2"), or a raw mode name. The packet is 12 bytes, so
// this cannot carry a full mode ID plus input; the PM5-specific
// CMD_PM5_STANDALONE_START does that. Returns false when the string was not
// a known mode, so the handler can reply with an error.
bool RunPm5Multi(bool arg_is_string) {
    const uint8_t *bb = BigBuf_get_EM_addr();
    if (arg_is_string && bb[0] && bb[0] != 1) { // 1 = the default arg byte
        const char *arg = (const char *)bb;
        char id[STANDALONE_MODE_ID_MAX];
        // mlen==0 leaves the rest of BigBuf stale; never scan past the ID.
        size_t len = 0;
        while (len < sizeof(id) && arg[len])
            len++;
        if (len >= sizeof(id)) {
            Dbprintf("Mode ID too long (%u bytes)", (unsigned)len);
            return false;
        }
        memcpy(id, arg, len);
        id[len] = 0;
        StandAloneMode();
        if (run_mode_by_id(id, NULL))
            return true;
        // "hw standalone -b <proto>" predates the launcher: it names a
        // protocol, not a mode. Only unisniff ever read it.
        if (strcmp(id, "14a") == 0 || strcmp(id, "14b") == 0 || strcmp(id, "15") == 0 ||
                strcmp(id, "iclass") == 0) {
            if (run_mode_by_id("HF_UNISNIFF", id))
                return true;
        }
        Dbprintf("Unknown standalone mode '%s'", id);
        return false;
    }
    RunMod();
    return true;
}

// PM5-specific start (CMD_PM5_STANDALONE_START): mode ID and mode input in
// separate fields. Returns false when the ID is unknown.
bool RunPm5MultiStart(const char *id, const char *input) {
    StandAloneMode();
    rgb_mode();
    if (run_mode_by_id(id, input)) {
        rgb_off();
        return true;
    }
    rgb_off();
    Dbprintf("Unknown standalone mode '%s'", id);
    return false;
}

static void launcher_wait_release(void) {
    while (BUTTON_PRESS())
        WDT_HIT();
    SpinDelay(50);
}

static void launch_favorite(const char *id, unsigned slot) {
    // Wait for release so the mode's own hold-to-exit does not fire immediately.
    launcher_wait_release();
    LEDsoff();
    if (id[0] && run_mode_by_id(id, NULL)) {
        // Do not let the press that exited the mode re-trigger the launcher.
        launcher_wait_release();
    } else {
        Dbprintf("[!] Slot %u is empty or unavailable", slot);
        LED_A_ON();
        SpinDelay(300);
        LEDsoff();
    }
}

void RunMod(void) {
    pm5_favorites_t settings;
    if (pm5multi_favs_load(&settings) != PM3_SUCCESS) {
        DbpString("[!] Cannot read PM5 favourites");
        launcher_wait_release();
        return;
    }
    if (settings.active == 1) {
        launch_favorite(settings.favs[0], 1);
        LEDsoff();
        return;
    }

    StandAloneMode();
    int selected = 0; // 0 = Back
    update_entry(selected, settings.active);
    rgb_menu();
    // The entry hold that got us here may still be down; consume it so the
    // first menu action is a fresh press.
    launcher_wait_release();
    while (!data_available()) {
        WDT_HIT();
        int button = BUTTON_HELD(1000);
        if (button == BUTTON_SINGLE_CLICK) {
            selected = (selected + 1) % (settings.active + 1);
            update_entry(selected, settings.active);
            SpinDelay(50);
        } else if (button == BUTTON_HOLD) {
            if (!selected) {
                launcher_wait_release();
                break;
            }
            rgb_mode();
            launch_favorite(settings.favs[selected - 1], selected);
            rgb_menu();
            update_entry(selected, settings.active);
        }
    }
    LEDsoff();
    rgb_off();
}
