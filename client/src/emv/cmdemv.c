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
// EMV commands
//-----------------------------------------------------------------------------

#ifndef _WIN32
#define _POSIX_C_SOURCE 200112L
#endif
#include "cmdemv.h"
#include <string.h>
#include <time.h>
#include "comms.h"          // DropField
#include "cmdsmartcard.h"   // smart_select
#include "cmdtrace.h"
#include "emvjson.h"
#include "test/cryptotest.h"
#include "cliparser.h"
#include "cmdparser.h"
#include "proxmark3.h"
#include "emv_roca.h"
#include "emvcore.h"
#include "cmdhf14a.h"
#include "dol.h"
#include "ui.h"
#include "emv_tags.h"
#include "fileutils.h"
#include "protocols.h"      // ISO7816 APDU return codes
#include "iso7816/iso7816core.h" // ISO7816_ERR_SHORT_REPLY
#include "commonutil.h"     // MemBeToUint2byte
#include <mbedtls/des.h>    // DES
#include "crypto/libpcrypto.h"
#include "iso4217.h"        // currency lookup

static int CmdHelp(const char *Cmd);
static int emv_test_reader_details(void);

static const char *emv_format_reply_status(uint16_t sw, char *text, size_t size) {
    if (!sw)
        return "no status word";

    snprintf(text, size, "status %04X", sw);
    return text;
}

#define TLV_ADD(tag, value)( tlvdb_change_or_add_node(tlvRoot, tag, sizeof(value) - 1, (const unsigned char *)value) )

static int emv_transaction_date(uint8_t date[3]) {
    time_t now = time(NULL);
    struct tm local_date;
#ifdef _WIN32
    if (now == (time_t)-1 || localtime_s(&local_date, &now) != 0) {
#else
    if (now == (time_t)-1 || localtime_r(&now, &local_date) == NULL) {
#endif
        return PM3_ESOFT;
    }

    int year = (local_date.tm_year + 1900) % 100;
    int month = local_date.tm_mon + 1;
    int day = local_date.tm_mday;
    date[0] = (uint8_t)(((year / 10) << 4) | (year % 10));
    date[1] = (uint8_t)(((month / 10) << 4) | (month % 10));
    date[2] = (uint8_t)(((day / 10) << 4) | (day % 10));
    return PM3_SUCCESS;
}

static int ParamLoadDefaults(struct tlvdb *tlvRoot) {
    uint8_t date[3];
    if (emv_transaction_date(date) != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Cannot read the local date for EMV tag 9A");
        return PM3_ESOFT;
    }

    uint8_t un[4];
    uint8_t un_msd_digits[8];
    uint8_t un_msd[4];
    if (pcrypto_rng_fill_oneshot(un, sizeof(un), "emv un") != PM3_SUCCESS ||
            pcrypto_rng_fill_oneshot(un_msd_digits, sizeof(un_msd_digits), "emv un msd") != PM3_SUCCESS) {
        PrintAndLogEx(ERR, "Cannot generate EMV unpredictable numbers; transaction stopped");
        return PM3_ESOFT;
    }

    for (size_t i = 0; i < sizeof(un_msd); i++) {
        un_msd[i] = (uint8_t)(((un_msd_digits[2 * i] % 10) << 4) |
                              (un_msd_digits[2 * i + 1] % 10));
    }

    // 9F02:(Amount, authorized (Numeric)) len:6
    TLV_ADD(0x9F02, "\x00\x00\x00\x00\x01\x00");
    // 9F1A:(Terminal Country Code) len:2
    // ISO 3166-1 numeric code for the US, in BCD.
    TLV_ADD(0x9F1A, "\x08\x40");
    // 5F2A:(Transaction Currency Code) len:2
    // USD 840, EUR 978, RUR 810, RUB 643, RUR 810(old), UAH 980, AZN 031, n/a 999
    TLV_ADD(0x5F2A, "\x08\x40");
    // 9A:(Transaction Date) len:3, local date in BCD YYMMDD.
    tlvdb_change_or_add_node(tlvRoot, 0x9A, sizeof(date), date);
    // 9C:(Transaction Type) len:1
    //     | 00 => Goods and Service
    //     | 01 => Cash
    TLV_ADD(0x9C,   "\x00");
    // 9F37 Unpredictable Number (UN) len:4
    tlvdb_change_or_add_node(tlvRoot, 0x9F37, sizeof(un), un);

    // 9F6A Unpredictable Number (MSD for UDOL) len:4, n8 BCD
    tlvdb_change_or_add_node(tlvRoot, 0x9F6A, sizeof(un_msd), un_msd);
    // 9F66:(Terminal Transaction Qualifiers (TTQ)) len:4
    TLV_ADD(0x9F66, "\x26\x00\x00\x00"); // qVSDC
    // 9F35:(Terminal Type) len:1
    // 22: attended, offline with online capability.
    TLV_ADD(0x9F35, "\x22");
    // 9F6E:(Enhanced Contactless Reader Capabilities) len:4
    // Amex Expresspay reader capabilities.
    TLV_ADD(0x9F6E, "\xD8\xE0\x00\x00");
    // 95:(Terminal Verification Results) len:5
    // all OK TVR
    TLV_ADD(0x95,   "\x00\x00\x00\x00\x00");
    // 9F4E Merchant Name and Location len:x
    TLV_ADD(0x9F4E, "proxmark3rdv4\x00");
    return PM3_SUCCESS;
}

/*
static int emv_calc_cvv(const uint8_t *pan, size_t panlen, const uint8_t *expiry, const uint8_t *servicecode, const uint8_t *atc) {

    uint8_t key[16] = {0};
    memset(key, 0x30, sizeof(key));

    uint8_t d[32] = {0};
    uint8_t *pd = d;

    memcpy(pd, pan, panlen);
    pd += panlen;
    memcpy(pd, expiry, 4);
    pd += 4;

    // cvv/cvc
    memcpy(pd, servicecode, 3);
    pd += 3;

    // atc
    memcpy(pd, atc, 4);

    uint8_t encrypted[16] = {0};

    // zero padding?!?

    mbedtls_des_context ctx;
    mbedtls_des_setkey_enc(&ctx, key);
    mbedtls_des_crypt_ecb(&ctx, d, encrypted);
    mbedtls_des_crypt_ecb(&ctx, d + 6, encrypted + 6);

    // xor
    for (size_t i = 16; i < 32; i++) {
        d[i] ^= encrypted[i - 16];
    }

    mbedtls_des_free(&ctx);

    PrintAndLogEx(INFO, "key... %s", sprint_hex_inrow(key, sizeof(key)));
    PrintAndLogEx(INFO, "d..... %s", sprint_hex_inrow(d, sizeof(d)));


    mbedtls_des3_context ctx3;
    mbedtls_des3_init(&ctx3);
    mbedtls_des3_set2key_enc(&ctx3, key);
    mbedtls_des3_set2key_dec(&ctx3, key);
    mbedtls_des3_crypt_ecb(&ctx3, d, encrypted);
    mbedtls_des3_free(&ctx3);

    PrintAndLogEx(INFO, "enc... %s", sprint_hex_inrow(encrypted, sizeof(encrypted)));

    memset(encrypted, 0, sizeof(encrypted));
    des3_encrypt(encrypted, d, key, 2);
    PrintAndLogEx(INFO, "enc... %s", sprint_hex_inrow(encrypted, sizeof(encrypted)));

    return PM3_SUCCESS;
}
*/


static void emv_print_log_record(const struct tlvdb *record) {
    /*
        The Log Format (9F4F) is a list in tag and length format (i.e., "TL" instead of TLV) See description in Table 33 on page 141.

        In your example, "9F 27 01 9F 02 06 5F 2A 02 9A 03 9F 36 02 9F 52 06 DF 3E 01 9F 21 03 9F 7C 14" means:

        9F27 01 (Cryptogram Information Data)
        9F02 06 (Amount, Authorised)
        5F2A 02 (Transaction Currency Code)
        9A 03 (Transaction Date)
        9F36 02 (Application Transaction Counter)
        9F52 06 (Terminal Compatibility Indicator)
        DF3E 01
        9F21 03 (Transaction Time)
        9F7C 14 (Visa Customer Exclusive Data)

    */
    for (; record; record = tlvdb_elm_get_next(record)) {
        const struct tlv *field = tlvdb_get_tlv(record);
        const uint8_t *value = field->value;
        const char *name = emv_get_tag_name(field);

        if (field->tag == 0x5f2a && field->len == 2) {
            char code[5];
            snprintf(code, sizeof(code), "%03X", MemBeToUint2byte(value));
            PrintAndLogEx(INFO, "%-30s... " _YELLOW_("%s") " (%s)", name, getCurrencyInfo(code), code);
        } else if (field->tag == 0x9a && field->len == 3) {
            PrintAndLogEx(INFO, "%-30s... " _YELLOW_("20%02X-%02X-%02X"), name, value[0], value[1], value[2]);
        } else if (field->tag == 0x9f21 && field->len == 3) {
            PrintAndLogEx(INFO, "%-30s... " _YELLOW_("%02X:%02X:%02X"), name, value[0], value[1], value[2]);
        } else {
            PrintAndLogEx(INFO, "%-30s... " _YELLOW_("%s"), name, sprint_hex_inrow(value, field->len));
        }
    }
}

enum { EMV_PAN_MAX_DIGITS = 19 };

static void emv_print_pan_digits(const char *pan, size_t digits) {
    char formatted[EMV_PAN_MAX_DIGITS + (EMV_PAN_MAX_DIGITS - 1) / 4 + 1];
    size_t pos = 0;
    for (size_t i = 0; i < digits; i++) {
        if (i && i % 4 == 0)
            formatted[pos++] = ' ';
        formatted[pos++] = pan[i];
    }
    formatted[pos] = '\0';
    PrintAndLogEx(INFO, "PAN.................. " _GREEN_("%s"), formatted);
}

// Book 3 v4.4, section 4.3: compressed numeric values are padded with F.
static size_t emv_pan_length(const char *encoded) {
    size_t digits = strspn(encoded, "0123456789");
    if (!digits || digits > EMV_PAN_MAX_DIGITS)
        return 0;

    const char *padding = encoded + digits;
    if (strspn(padding, "Ff") != strlen(padding))
        return 0;
    return digits;
}

static void emv_print_pan(const struct tlv *pan) {
    if (!pan || !pan->len || pan->len > (EMV_PAN_MAX_DIGITS + 1) / 2)
        return;

    const char *encoded = sprint_hex_inrow(pan->value, pan->len);
    size_t digits = emv_pan_length(encoded);
    if (digits)
        emv_print_pan_digits(encoded, digits);
}

typedef struct {
    const char *pan;
    size_t pan_len;
    const char *name;
    size_t name_len;
    const char *expiry;
    size_t discretionary_len;
} emv_track_fields_t;

// ISO/IEC 7813 format B and EMV Book 3 Annex A, Track 2 Equivalent Data.
static bool emv_decode_track(const char *data, bool track1, emv_track_fields_t *fields) {
    if (track1 && *data != 'B')
        return false;

    fields->pan = track1 ? data + 1 : data;
    fields->pan_len = strspn(fields->pan, "0123456789");
    const char *separator = fields->pan + fields->pan_len;
    if (!fields->pan_len || fields->pan_len > EMV_PAN_MAX_DIGITS || *separator != (track1 ? '^' : 'D'))
        return false;

    fields->name = NULL;
    fields->name_len = 0;
    if (track1) {
        fields->name = separator + 1;
        separator = strchr(fields->name, '^');
        if (!separator)
            return false;
        fields->name_len = separator - fields->name;
    }

    fields->expiry = separator + 1;
    size_t digits = strspn(fields->expiry, "0123456789");
    if (digits < 7)
        return false;

    const char *tail = fields->expiry + 7;
    fields->discretionary_len = strlen(tail);
    if (!track1) {
        const char *padding = fields->expiry + digits;
        if (*padding && strcmp(padding, "F") != 0)
            return false;
        fields->discretionary_len = digits - 7;
    }
    return true;
}

static void emv_print_track(const struct tlv *field, const char *label, bool verbose) {
    if (!field || !field->len)
        return;
    bool track1 = field->tag == 0x56;
    const char *data = track1 ? sprint_ascii(field->value, field->len) : sprint_hex_inrow(field->value, field->len);
    PrintAndLogEx(INFO, "%s " _YELLOW_("%s"), label, data);

    emv_track_fields_t fields;
    if (!verbose || !emv_decode_track(data, track1, &fields))
        return;

    emv_print_pan_digits(fields.pan, fields.pan_len);
    if (fields.name_len)
        PrintAndLogEx(INFO, "Cardholder........... " _YELLOW_("%.*s"), (int)fields.name_len, fields.name);
    PrintAndLogEx(INFO, "Expiry (MM/YY)....... %.2s/%.2s", fields.expiry + 2, fields.expiry);
    PrintAndLogEx(INFO, "Service code......... %.3s", fields.expiry + 4);
    if (fields.discretionary_len)
        PrintAndLogEx(INFO, "Discretionary data... %.*s", (int)fields.discretionary_len, fields.expiry + 7);
}

// Formats and locations from EMV Book 3 v4.4, Annex A.
// https://www.emvco.com/specifications/book-3-application-specification-2/
enum {
    EMV_CARDHOLDER_NAME = 0x5f20,
    EMV_CARDHOLDER_NAME_EXTENDED = 0x9f0b,
    EMV_APPLICATION_EXPIRY = 0x5f24,
    EMV_APPLICATION_EFFECTIVE = 0x5f25,
    EMV_ISSUER_COUNTRY = 0x5f28,
    EMV_LANGUAGE_PREFERENCE = 0x5f2d,
    EMV_APPLICATION_VERSION = 0x9f08,
    EMV_APPLICATION_CURRENCY = 0x9f42,
    EMV_LOWER_OFFLINE_LIMIT = 0x9f14,
    EMV_UPPER_OFFLINE_LIMIT = 0x9f23,
};

static const char *emv_format_cardholder_name(const struct tlv *field) {
    if (!field)
        return NULL;

    size_t len = field->len;
    while (len && (field->value[len - 1] == ' ' || field->value[len - 1] == '\0'))
        len--;

    for (size_t i = 0; i < len; i++) {
        uint8_t c = field->value[i];
        if (c != ' ' && c != '/' && c != '\0')
            return sprint_ascii(field->value, len);
    }
    return NULL;
}

static void emv_print_cardholder_name(const struct tlvdb *fields, const char *label) {
    const struct tlv *name = tlvdb_get(fields, EMV_CARDHOLDER_NAME, NULL);
    const struct tlv *extended_name = tlvdb_get(fields, EMV_CARDHOLDER_NAME_EXTENDED, NULL);
    const char *cardholder = emv_format_cardholder_name(extended_name);
    if (!cardholder)
        cardholder = emv_format_cardholder_name(name);
    if (cardholder)
        PrintAndLogEx(INFO, "%s " _YELLOW_("%s"), label, cardholder);
    else if (name || extended_name)
        PrintAndLogEx(INFO, "%s Not provided", label);
}

static void emv_print_card_details(struct tlvdb *root, bool verbose) {

    // extract application preferred name
    struct tlvdb *prefname_full = tlvdb_find_full(root, 0x9F12);
    if (prefname_full != NULL) {
        const struct tlv *prefname_tlv = tlvdb_get_tlv(prefname_full);
        if (prefname_tlv->len)
            PrintAndLogEx(INFO, "Application.......... " _YELLOW_("%s"), sprint_ascii(prefname_tlv->value, prefname_tlv->len));
    }

    // extract application label
    struct tlvdb *alabel = tlvdb_find_full(root, 0x50);
    if (alabel != NULL) {
        const struct tlv *alabel_tlv = tlvdb_get_tlv(alabel);
        if (alabel_tlv->len)
            PrintAndLogEx(INFO, "Label................ " _YELLOW_("%s"), sprint_ascii(alabel_tlv->value, alabel_tlv->len));
    }

    // extract language preference
    struct tlvdb *lang_full = tlvdb_find_full(root, 0x5F2D);
    if (lang_full != NULL) {
        const struct tlv *lang_tlv = tlvdb_get_tlv(lang_full);
        if (lang_tlv->len)
            PrintAndLogEx(INFO, "Language............. " _YELLOW_("%s"), sprint_ascii(lang_tlv->value, lang_tlv->len));
    }

    // Application Currency Code
    struct tlvdb *acc_full = tlvdb_find_full(root, 0x9F42);
    if (acc_full != NULL) {
        const struct tlv *acc_tlv = tlvdb_get_tlv(acc_full);
        if (acc_tlv->len == 2) {
            uint16_t acc = MemBeToUint2byte((const uint8_t *)acc_tlv->value);

            char tmp[5] = {0};
            snprintf(tmp, sizeof(tmp), "%x%02x", acc_tlv->value[0], acc_tlv->value[1]);
            const char *cn = getCurrencyInfo(tmp);

            PrintAndLogEx(INFO, "Currency Code........ " _YELLOW_("%s") " ( %x )", cn, acc);
        }
    }

    // Application Effective Date
    struct tlvdb *aeffect_full = tlvdb_find_full(root, 0x5F25);
    if (aeffect_full != NULL) {
        const struct tlv *aaeffect_tlv = tlvdb_get_tlv(aeffect_full);
        if (aaeffect_tlv->len == 3) {
            PrintAndLogEx(INFO, "Effective date....... " _YELLOW_("20%02x-%02x-%02x"),
                          aaeffect_tlv->value[0],
                          aaeffect_tlv->value[1],
                          aaeffect_tlv->value[2]
                         );
        }
    }

    // Application Expiration Date
    struct tlvdb *aexd_full = tlvdb_find_full(root, 0x5F24);
    if (aexd_full != NULL) {
        const struct tlv *aexd_tlv = tlvdb_get_tlv(aexd_full);
        if (aexd_tlv->len == 3) {
            PrintAndLogEx(INFO, "Expiration date...... " _YELLOW_("20%02x-%02x-%02x"),
                          aexd_tlv->value[0],
                          aexd_tlv->value[1],
                          aexd_tlv->value[2]
                         );
        }
    }

    // Application Primary Account Number (PAN)
    emv_print_pan(tlvdb_get_tlv(tlvdb_find_full(root, 0x5A)));

    // Application Primary Account Number (PAN) sequence number
    struct tlvdb *apansq_full = tlvdb_find_full(root, 0x5F34);
    if (apansq_full != NULL) {
        const struct tlv *apansq_tlv = tlvdb_get_tlv(apansq_full);
        if (apansq_tlv->len == 1) {
            PrintAndLogEx(INFO, "PAN Sequence......... " _YELLOW_("%u"), apansq_tlv->value[0]);
        }
    }

    // Cardholder Name
    emv_print_cardholder_name(root, "Cardholder...........");

    // Track 1 Data
    emv_print_track(tlvdb_get(root, 0x56, NULL), "Track 1..............", verbose);

    // Track 2 Data
    emv_print_track(tlvdb_get(root, 0x9f6b, NULL), "Track 2..............", verbose);

    // Track 2 Equivalent Data
    emv_print_track(tlvdb_get(root, 0x57, NULL), "Track 2 equivalent...", verbose);

    // Track 3 Data
    // to be impl.

    // Unpredictable Number (UN)
    struct tlvdb *un1_full = tlvdb_find_full(root, 0x9f37);
    if (un1_full != NULL) {
        const struct tlv *un1_tlv = tlvdb_get_tlv(un1_full);
        if (un1_tlv->len) {
            PrintAndLogEx(INFO, "9F37 Unpredictable Number... " _YELLOW_("%s"), sprint_hex_inrow(un1_tlv->value, un1_tlv->len));
        }
    }

    // Unpredictable Number (UN)
    struct tlvdb *un_full = tlvdb_find_full(root, 0x9f6a);
    if (un_full != NULL) {
        const struct tlv *un_tlv = tlvdb_get_tlv(un_full);
        if (un_tlv->len) {
            PrintAndLogEx(INFO, "9F6A Unpredictable Number... " _YELLOW_("%s"), sprint_hex_inrow(un_tlv->value, un_tlv->len));
        }
    }

    struct tlvdb *merch_full = tlvdb_find_full(root, 0x9f4e);
    if (merch_full != NULL) {
        const struct tlv *merch_tlv = tlvdb_get_tlv(merch_full);
        if (merch_tlv->len) {
            PrintAndLogEx(INFO, "Merchant Name and Location... " _YELLOW_("%s"), sprint_hex_inrow(merch_tlv->value, merch_tlv->len));
        }
    }

}

static void emv_parse_card_details(const uint8_t *data, size_t len, bool verbose) {
    struct tlvdb *record = tlvdb_parse_multi(data, len);
    if (record) {
        emv_print_card_details(record, verbose);
        tlvdb_free(record);
    }
}

// Resolve --t0 / --t1 for the contact interface. The ARM switches a card
// offering no T=0 over by itself; this is for one that offers both.
static int emv_set_protocol(bool use_t0, bool use_t1, Iso7816CommandChannel channel) {

    if (use_t0 && use_t1) {
        PrintAndLogEx(FAILED, "Choose either --t0 or --t1, not both");
        return PM3_EINVARG;
    }

    if ((use_t0 || use_t1) && (channel != CC_CONTACT)) {
        PrintAndLogEx(FAILED, "--t0 and --t1 only apply to the contact interface, add -w");
        return PM3_EINVARG;
    }

    SetSmartcardProtocolT1(use_t1);
    return PM3_SUCCESS;
}

static int CmdEMVSelect(const char *Cmd) {
    uint8_t data[APDU_AID_LEN] = {0};
    int datalen = 0;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv select",
                  "Executes select applet command",
                  "emv select -s a00000000101    -> select card, select applet\n"
                  "emv select -st a00000000101   -> select card, select applet, show result in TLV\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("s",  "select",  "Activate field and select card"),
        arg_lit0("k",  "keep",    "Keep field for next command"),
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",     "TLV decode results"),
        arg_lit0("w",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_str1(NULL, NULL, "<hex>", "Applet AID"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool leaveSignalON = arg_get_lit(ctx, 2);
    bool show_apdu = arg_get_lit(ctx, 3);
    bool decodeTLV = arg_get_lit(ctx, 4);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 5))
        channel = CC_CONTACT;
    Iso7816PrintChannel(channel);
    CLIGetHexWithReturn(ctx, 6, data, &datalen);
    bool use_t0 = arg_get_lit(ctx, 7);
    bool use_t1 = arg_get_lit(ctx, 8);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    SetAPDULogging(show_apdu);

    // exec
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    int res = EMVSelect(channel, activateField, leaveSignalON, data, datalen, buf, sizeof(buf), &len, &sw, NULL);

    if (sw)
        PrintAndLogEx(INFO, "APDU response status: %04x - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));

    if (res) {
        // No status word means the card said nothing at all, as opposed to
        // answering with an error - worth distinguishing, and worth saying:
        // this used to return silently and look like the command had worked.
        if (sw == 0) {
            PrintAndLogEx(FAILED, "No answer from card ( %d )", res);
            if (channel == CC_CONTACT) {
                if (GetSmartcardProtocolT1()) {
                    PrintAndLogEx(HINT, "Hint: Card was driven as T=1. Drop `" _YELLOW_("--t1") "` to use T=0");
                } else {
                    PrintAndLogEx(HINT, "Hint: Is the card T=1? Try `" _YELLOW_("--t1") "`");
                }
            }
        }
        SetAPDULogging(false);
        return res;
    }

    if (decodeTLV)
        TLVPrintFromBuffer(buf, len);

    SetAPDULogging(false);
    return PM3_SUCCESS;
}

static int CmdEMVSmartToNFC(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv smart2nfc",
                  "Executes ISO14443a payment, TX using ISO7816 interface for authentication",
                  "emv smart2nfc -t     -> test that the attached card is working (must be VISA)\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("t",  "test",    "test that the attached card is working (must be VISA)"),
        arg_str0("u", "uid", "<hex>", "optional 7 hex bytes UID"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int uidlen = 0;
    uint8_t uid[7] = {0};
    CLIGetHexWithReturn(ctx, 2, uid, &uidlen);

    if (uidlen == 0) {
        PrintAndLogEx(SUCCESS, "No UID provided, using default.");
        uint8_t default_uid[7] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
        memcpy(uid, default_uid, sizeof(default_uid));
        uidlen = sizeof(default_uid);
    } else if (uidlen != 7) {
        PrintAndLogEx(FAILED, "UID must be 7 bytes long.");
        return PM3_EINVARG;
    }

    PrintAndLogEx(SUCCESS, "UID length is %d", uidlen);

    bool testMode = arg_get_lit(ctx, 1);
    bool show_apdu = true;

    if (testMode) {
        PrintAndLogEx(SUCCESS, "Test mode enabled.");
    } else {
        PrintAndLogEx(SUCCESS, "Test mode disabled.");
    }

    CLIParserFree(ctx);

    // todo for PR: check this is relevant for us.
    SetAPDULogging(show_apdu);

    hf14a_emv_sim_t payload;

    memcpy(payload.uid, uid, uidlen);

    // Set up the flags for 2K mifare sim with RATS
    uint16_t flags = 0;

    FLAG_SET_UID_IN_DATA(flags, uidlen);
    if (IS_FLAG_UID_IN_EMUL(flags)) {
        PrintAndLogEx(WARNING, "Invalid parameter for UID");
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    FLAG_SET_MF_SIZE(flags, MIFARE_2K_MAX_BYTES);

    flags |= FLAG_ATQA_IN_DATA;
    flags |= FLAG_SAK_IN_DATA;

    payload.flags = flags;
    payload.exitAfter = 0x1;
    payload.atqa = 0x0;
    payload.sak = 0x20;

    clearCommandBuffer();
    SendCommandNG(CMD_HF_ISO14443A_EMV_SIMULATE, (uint8_t *)&payload, sizeof(payload));

    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " to abort simulation");

    SetAPDULogging(false);
    return PM3_SUCCESS;
}

static int CmdEMVSearch(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv search",
                  "Try each application identifier (AID) in the client's list.\n"
                  "Use -s to activate the card first. Otherwise the field must be active.",
                  "emv search -s  -> list applications that accept SELECT\n"
                  "emv search -st -> decode each successful SELECT response");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("s",  "select",  "Activate the field and select the card"),
        arg_lit0("k",  "keep",    "Keep the field on for the next command"),
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",     "Decode TLV fields in each SELECT response"),
        arg_lit0("w",  "wired",   "Use contact mode (contactless by default)"),
        arg_lit0(NULL, "t0",      "Use T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1",      "Use T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool leaveSignalON = arg_get_lit(ctx, 2);
    bool show_apdu = arg_get_lit(ctx, 3);
    bool decodeTLV = arg_get_lit(ctx, 4);

    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 5)) {
        channel = CC_CONTACT;
    }

    Iso7816PrintChannel(channel);
    bool use_t0 = arg_get_lit(ctx, 6);
    bool use_t1 = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    emv_application_t *apps = NULL;

    bool old_logging = GetAPDULogging();
    SetAPDULogging(show_apdu);
    int res = EMVSearch(channel, activateField, leaveSignalON, decodeTLV, &apps, false);
    SetAPDULogging(old_logging);

    if (res != PM3_SUCCESS) {
        if (res == PM3_ENODATA)
            PrintAndLogEx(FAILED, "No known application accepted SELECT");
        else if (res == PM3_ECARDEXCHANGE)
            PrintAndLogEx(FAILED, "Application search stopped without a status word");
        else if (res != PM3_EOPABORTED)
            PrintAndLogEx(FAILED, "Search stopped (error %d)", res);

        // Without activation the ARM never reads the ATR, so it does not know
        // which protocols the card offers and cannot redirect a T=0 request to
        // a T=1 only card. That used to end here without a word.
        if ((channel == CC_CONTACT) && (activateField == false)) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("emv search -w -s") "`");
        }

        EMVFreeApplications(apps);
        return res;
    }

    PrintAndLogEx(SUCCESS, "Search completed.");

    // print list here
    if (decodeTLV == false) {
        EMVPrintApplications(apps);
    }

    EMVFreeApplications(apps);

    return PM3_SUCCESS;
}

static int CmdEMVPPSE(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv pse",
                  "Select a payment directory and show the response status.\n"
                  "Use -s to activate the card first. --summary activates it automatically.",
                  "emv pse --summary -> list applications advertised in the PPSE\n"
                  "emv pse -st       -> decode the PPSE response\n"
                  "emv pse -s1       -> select the PSE");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("s",  "select",  "Activate the field and select the card"),
        arg_lit0("k",  "keep",    "Keep the field on for the next command"),
        arg_lit0("1",  "pse",     "Select the PSE (1PAY.SYS.DDF01)"),
        arg_lit0("2",  "ppse",    "Select the PPSE (2PAY.SYS.DDF01, default)"),
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",     "Decode TLV fields in the directory response"),
        arg_lit0("w",  "wired",   "Use contact mode (contactless by default)"),
        arg_lit0(NULL, "t0",      "Use T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1",      "Use T=1 on the contact interface"),
        arg_lit0(NULL, "summary", "List advertised applications (PPSE only)"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool leaveSignalON = arg_get_lit(ctx, 2);
    uint8_t PSENum = 2;
    if (arg_get_lit(ctx, 3)) {
        PSENum = 1;
    }
    if (arg_get_lit(ctx, 4)) {
        PSENum = 2;
    }
    bool show_apdu = arg_get_lit(ctx, 5);
    bool decodeTLV = arg_get_lit(ctx, 6);

    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 7)) {
        channel = CC_CONTACT;
    }
    Iso7816PrintChannel(channel);
    bool use_t0 = arg_get_lit(ctx, 8);
    bool use_t1 = arg_get_lit(ctx, 9);
    bool summary = arg_get_lit(ctx, 10);
    CLIParserFree(ctx);

    if (summary && PSENum != 2) {
        PrintAndLogEx(FAILED, "--summary requires PPSE (-2)");
        return PM3_EINVARG;
    }

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    bool old_logging = GetAPDULogging();
    SetAPDULogging(show_apdu);

    // exec
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    int res = EMVSelectPSE(channel, activateField || summary, leaveSignalON, PSENum, buf, sizeof(buf), &len, &sw);

    if (sw)
        PrintAndLogEx(INFO, "APDU response status: %04x - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));

    SetAPDULogging(old_logging);
    if (res) {
        if (!sw)
            PrintAndLogEx(FAILED, "No answer from card ( %d )", res);
        return res;
    }

    if (!decodeTLV && !summary)
        return PM3_SUCCESS;

    struct tlvdb *directory = tlvdb_parse_emv(buf, len);
    if (!directory) {
        PrintAndLogEx(FAILED, "Invalid %s directory response", PSENum == 1 ? "PSE" : "PPSE");
        return PM3_EWRONGANSWER;
    }
    if (decodeTLV) {
        PrintAndLogEx(INFO, "-------------------- " _CYAN_("TLV decoded") " --------------------");
        TLVPrintFromTLV(directory);
    }
    if (summary)
        res = EMVPrintPPSEApplications(directory);
    tlvdb_free(directory);
    return res;
}

static int CmdEMVGPO(const char *Cmd) {
    uint8_t data[APDU_RES_LEN] = {0};
    int datalen = 0;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv gpo",
                  "Executes Get Processing Options command. It returns data in TLV format (0x77 - format2)\n"
                  "or plain format (0x80 - format1). Needs a EMV applet to be selected.",
                  "emv gpo -k              -> execute GPO\n"
                  "emv gpo -t 01020304     -> execute GPO with 4-byte PDOL data, show result in TLV\n"
                  "emv gpo -pmt 9F 37 04   -> load params from file, make PDOL data from PDOL, execute GPO with PDOL, show result in TLV\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("k",  "keep",    "Keep field ON for next command"),
        arg_lit0("p",  "params",  "Load parameters from `emv_defparams.json` file for PDOLdata making from PDOL and parameters"),
        arg_lit0("m",  "make",    "Make PDOLdata from PDOL (tag 9F38) and parameters (def: uses default parameters)"),
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",     "TLV decode results of selected applets"),
        arg_lit0("w",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_strx0(NULL,  NULL,    "<hex>", "PDOLdata/PDOL"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool leaveSignalON = arg_get_lit(ctx, 1);
    bool paramsLoadFromFile = arg_get_lit(ctx, 2);
    bool dataMakeFromPDOL = arg_get_lit(ctx, 3);
    bool show_apdu = arg_get_lit(ctx, 4);
    bool decodeTLV = arg_get_lit(ctx, 5);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 6)) {
        channel = CC_CONTACT;
    }
    Iso7816PrintChannel(channel);
    CLIGetHexWithReturn(ctx, 7, data, &datalen);
    bool use_t0 = arg_get_lit(ctx, 8);
    bool use_t1 = arg_get_lit(ctx, 9);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    bool old_logging = GetAPDULogging();
    SetAPDULogging(show_apdu);

    // Init TLV tree
    const char *alr = "Root terminal TLV tree";
    struct tlvdb *tlvRoot = tlvdb_fixed(1, strlen(alr), (const unsigned char *)alr);

    // calc PDOL
    struct tlv *pdol_data_tlv = NULL;
    struct tlvdb *tmp_ext = NULL;
    struct tlv data_tlv = {
        .tag = 0x83,
        .len = datalen,
        .value = (uint8_t *)data,
    };
    if (dataMakeFromPDOL) {
        if (ParamLoadDefaults(tlvRoot) != PM3_SUCCESS) {
            tlvdb_free(tlvRoot);
            DropFieldEx(channel);
            SetAPDULogging(false);
            return PM3_ESOFT;
        }

        if (paramsLoadFromFile) {
            PrintAndLogEx(INFO, "Params loading from file...");
            ParamLoadFromJson(tlvRoot);
        };

        tmp_ext = tlvdb_external(0x9f38, datalen, data);
        pdol_data_tlv = dol_process((const struct tlv *)tmp_ext, tlvRoot, 0x83);
        if (!pdol_data_tlv) {
            PrintAndLogEx(ERR, "Can't create PDOL TLV.");
            tlvdb_free(tmp_ext);
            tlvdb_free(tlvRoot);
            SetAPDULogging(old_logging);
            return PM3_ESOFT;
        }
    } else {
        if (paramsLoadFromFile) {
            PrintAndLogEx(WARNING, "Don't need to load parameters. Sending plain PDOL data...");
        }
        pdol_data_tlv = &data_tlv;
    }

    size_t pdol_data_tlv_data_len = 0;
    unsigned char *pdol_data_tlv_data = tlv_encode(pdol_data_tlv, &pdol_data_tlv_data_len);
    if (!pdol_data_tlv_data) {
        PrintAndLogEx(ERR, "Can't create PDOL data.");
        tlvdb_free(tmp_ext);
        tlvdb_free(tlvRoot);
        if (pdol_data_tlv != &data_tlv) {
            free(pdol_data_tlv);
        }
        SetAPDULogging(old_logging);
        return PM3_ESOFT;
    }
    PrintAndLogEx(INFO, "PDOL data[%zu]: %s", pdol_data_tlv_data_len, sprint_hex(pdol_data_tlv_data, pdol_data_tlv_data_len));

    // exec
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    struct tlvdb *gpo = NULL;
    int res = EMVGPO(channel, leaveSignalON, pdol_data_tlv_data, pdol_data_tlv_data_len, buf, sizeof(buf), &len, &sw, &gpo);
    free(pdol_data_tlv_data);

    if (pdol_data_tlv != &data_tlv)
        free(pdol_data_tlv);

    tlvdb_free(tmp_ext);
    tlvdb_free(tlvRoot);

    if (sw)
        PrintAndLogEx(INFO, "APDU response status: %04x - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));

    if (res == PM3_EWRONGANSWER)
        PrintAndLogEx(FAILED, "Invalid GPO response");

    if (decodeTLV && res == PM3_SUCCESS)
        TLVPrintFromTLV(gpo);

    tlvdb_free(gpo);
    SetAPDULogging(old_logging);
    return res;
}

static int CmdEMVReadRecord(const char *Cmd) {
    uint8_t data[APDU_RES_LEN] = {0};
    int datalen = 0;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv readrec",
                  "Executes Read Record command. It returns data in TLV format.\n"
                  "Needs a bank applet to be selected and sometimes needs GPO to be executed.",
                  "emv readrec -k 0101   -> read file SFI=01, SFIrec=01\n"
                  "emv readrec -kt 0201  -> read file 0201 and show result in TLV\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("k",  "keep",    "Keep field ON for next command"),
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",     "TLV decode results of selected applets"),
        arg_lit0("w",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_strx1(NULL, NULL,     "<hex>", "<SFI 1 byte><SFIrecord 1 byte"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool leaveSignalON = arg_get_lit(ctx, 1);
    bool show_apdu = arg_get_lit(ctx, 2);
    bool decodeTLV = arg_get_lit(ctx, 3);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 4)) {
        channel = CC_CONTACT;
    }
    Iso7816PrintChannel(channel);
    CLIGetHexWithReturn(ctx, 5, data, &datalen);
    bool use_t0 = arg_get_lit(ctx, 6);
    bool use_t1 = arg_get_lit(ctx, 7);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    if (datalen != 2) {
        PrintAndLogEx(ERR, "Command needs to have 2 bytes of data");
        return PM3_EINVARG;
    }

    bool old_logging = GetAPDULogging();
    SetAPDULogging(show_apdu);

    // exec
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    int res = EMVReadRecord(channel, leaveSignalON, data[0], data[1], buf, sizeof(buf), &len, &sw, NULL);
    SetAPDULogging(old_logging);

    if (sw)
        PrintAndLogEx(INFO, "APDU response status: %04x - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));

    if (res)
        return res;


    if (decodeTLV)
        TLVPrintFromBuffer(buf, len);

    return PM3_SUCCESS;
}

static int CmdEMVAC(const char *Cmd) {
    uint8_t data[APDU_RES_LEN] = {0};
    int datalen = 0;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv genac",
                  "Generate Application Cryptogram command. It returns data in TLV format.\n"
                  "Needs a EMV applet to be selected and GPO to be executed.",
                  "emv genac -k 0102         -> generate AC with 2-byte CDOLdata and keep field ON after command\n"
                  "emv genac -t 01020304     -> generate AC with 4-byte CDOL data, show result in TLV\n"
                  "emv genac -d aac 01020304 -> generate AC with 4-byte CDOL data and terminal decision 'declined'\n"
                  "emv genac -pmt 9F 37 04   -> load params from file, make CDOL data from CDOL, generate AC with CDOL, show result in TLV");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("k",  "keep",     "Keep field ON for next command"),
        arg_lit0("c",  "cda",      "Executes CDA transaction. Needs to get SDAD in results."),
        arg_str0("d",  "decision", "<aac|tc|arqc>", "Terminal decision. aac - declined, tc - approved, arqc - online authorisation requested"),
        arg_lit0("p",  "params",   "Load parameters from `emv_defparams.json` file for CDOLdata making from CDOL and parameters"),
        arg_lit0("m",  "make",     "Make CDOLdata from CDOL (tag 8C and 8D) and parameters (def: use default parameters)"),
        arg_lit0("a",  "apdu",     "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",      "TLV decode results of selected applets"),
        arg_lit0("w",  "wired",    "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_strx1(NULL, NULL,      "<hex>", "CDOLdata/CDOL"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool leaveSignalON = arg_get_lit(ctx, 1);
    bool trTypeCDA = arg_get_lit(ctx, 2);
    uint8_t termDecision = 0xff;
    if (arg_get_str_len(ctx, 3)) {
        if (!strncmp(arg_get_str(ctx, 3)->sval[0], "aac", 4)) {
            termDecision = EMVAC_AAC;
        }
        if (!strncmp(arg_get_str(ctx, 3)->sval[0], "tc", 4)) {
            termDecision = EMVAC_TC;
        }
        if (!strncmp(arg_get_str(ctx, 3)->sval[0], "arqc", 4)) {
            termDecision = EMVAC_ARQC;
        }

        if (termDecision == 0xFF) {
            PrintAndLogEx(ERR, "ERROR: can't find terminal decision '%s'", arg_get_str(ctx, 3)->sval[0]);
            CLIParserFree(ctx);
            return PM3_EINVARG;
        }
    } else {
        termDecision = EMVAC_TC;
    }

    if (trTypeCDA) {
        termDecision = termDecision | EMVAC_CDAREQ;
    }
    bool paramsLoadFromFile = arg_get_lit(ctx, 4);
    bool dataMakeFromCDOL = arg_get_lit(ctx, 5);
    bool show_apdu = arg_get_lit(ctx, 6);
    bool decodeTLV = arg_get_lit(ctx, 7);

    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 8)) {
        channel = CC_CONTACT;
    }

    Iso7816PrintChannel(channel);
    CLIGetHexWithReturn(ctx, 9, data, &datalen);
    bool use_t0 = arg_get_lit(ctx, 10);
    bool use_t1 = arg_get_lit(ctx, 11);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    SetAPDULogging(show_apdu);

    // Init TLV tree
    const char *alr = "Root terminal TLV tree";
    struct tlvdb *tlvRoot = tlvdb_fixed(1, strlen(alr), (const unsigned char *)alr);

    // calc CDOL
    struct tlv *cdol_data_tlv = NULL;
    struct tlvdb *tmp_ext = NULL;
    struct tlv data_tlv = {
        .tag = 0x01,
        .len = datalen,
        .value = (uint8_t *)data,
    };

    if (dataMakeFromCDOL) {
        if (ParamLoadDefaults(tlvRoot) != PM3_SUCCESS) {
            tlvdb_free(tlvRoot);
            DropFieldEx(channel);
            SetAPDULogging(false);
            return PM3_ESOFT;
        }

        if (paramsLoadFromFile) {
            PrintAndLogEx(INFO, "Params loading from file...");
            ParamLoadFromJson(tlvRoot);
        };

        tmp_ext = tlvdb_external(0x8c, datalen, data);
        cdol_data_tlv = dol_process((const struct tlv *)tmp_ext, tlvRoot, 0x01); // 0x01 - dummy tag
        if (!cdol_data_tlv) {
            PrintAndLogEx(ERR, "Can't create CDOL TLV.");
            tlvdb_free(tmp_ext);
            tlvdb_free(tlvRoot);
            SetAPDULogging(false);
            return PM3_ESOFT;
        }
    } else {
        if (paramsLoadFromFile) {
            PrintAndLogEx(WARNING, "Don't need to load parameters. Sending plain CDOL data...");
        }
        cdol_data_tlv = &data_tlv;
    }

    PrintAndLogEx(INFO, "CDOL data[%zu]: %s", cdol_data_tlv->len, sprint_hex(cdol_data_tlv->value, cdol_data_tlv->len));

    // exec
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    int res = EMVAC(channel, leaveSignalON, termDecision, (uint8_t *)cdol_data_tlv->value, cdol_data_tlv->len, buf, sizeof(buf), &len, &sw, tlvRoot);
    SetAPDULogging(false);

    if (cdol_data_tlv != &data_tlv)
        free(cdol_data_tlv);

    tlvdb_free(tmp_ext);
    tlvdb_free(tlvRoot);

    if (sw)
        PrintAndLogEx(INFO, "APDU response status: %04x - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));

    if (res)
        return res;

    if (decodeTLV)
        TLVPrintFromBuffer(buf, len);

    return PM3_SUCCESS;
}

static int CmdEMVGenerateChallenge(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv challenge",
                  "Executes Generate Challenge command. It returns 4 or 8-byte random number from card.\n"
                  "Needs a EMV applet to be selected and GPO to be executed.",
                  "emv challenge     -> get challenge\n"
                  "emv challenge -k  -> get challenge, keep filled ON\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("k",  "keep",    "Keep field ON for next command"),
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("w",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool leaveSignalON = arg_get_lit(ctx, 1);
    bool show_apdu = arg_get_lit(ctx, 2);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 3)) {
        channel = CC_CONTACT;
    }
    Iso7816PrintChannel(channel);
    bool use_t0 = arg_get_lit(ctx, 4);
    bool use_t1 = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    SetAPDULogging(show_apdu);

    // exec
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    int res = EMVGenerateChallenge(channel, leaveSignalON, buf, sizeof(buf), &len, &sw, NULL);
    SetAPDULogging(false);

    if (sw)
        PrintAndLogEx(INFO, "APDU response status: %04x - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));

    if (res)
        return res;

    PrintAndLogEx(SUCCESS, "Challenge: %s", sprint_hex(buf, len));

    if (len != 4 && len != 8) {
        PrintAndLogEx(WARNING, "Length of challenge must be 4 or 8, got " _YELLOW_("%zu"), len);
    }

    return PM3_SUCCESS;
}

static int CmdEMVInternalAuthenticate(const char *Cmd) {
    uint8_t data[APDU_RES_LEN] = {0};
    int datalen = 0;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv intauth",
                  "Generate Internal Authenticate command. Usually needs 4-byte random number. It returns data in TLV format .\n"
                  "Needs a EMV applet to be selected and GPO to be executed.",

                  "emv intauth -k 01020304   -> execute Internal Authenticate with 4-byte DDOLdata and keep field ON after command\n"
                  "emv intauth -t 01020304   -> execute Internal Authenticate with 4-byte DDOL data, show result in TLV\n"
                  "emv intauth -pmt 9F 37 04 -> load params from file, make DDOL data from DDOL, Internal Authenticate with DDOL, show result in TLV");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("k",  "keep",    "Keep field ON for next command"),
        arg_lit0("p",  "params",  "Load parameters from `emv_defparams.json` file for DDOLdata making from DDOL and parameters"),
        arg_lit0("m",  "make",    "Make DDOLdata from DDOL (tag 9F49) and parameters (def: use default parameters)"),
        arg_lit0("a",  "apdu",    "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",     "TLV decode results of selected applets"),
        arg_lit0("w",  "wired",   "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_strx1(NULL, NULL,     "<hex>", "DDOLdata/DDOL"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, false);

    bool leaveSignalON = arg_get_lit(ctx, 1);
    bool paramsLoadFromFile = arg_get_lit(ctx, 2);
    bool dataMakeFromDDOL = arg_get_lit(ctx, 3);
    bool show_apdu = arg_get_lit(ctx, 4);
    bool decodeTLV = arg_get_lit(ctx, 5);
    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 6)) {
        channel = CC_CONTACT;
    }
    Iso7816PrintChannel(channel);
    CLIGetHexWithReturn(ctx, 7, data, &datalen);
    bool use_t0 = arg_get_lit(ctx, 8);
    bool use_t1 = arg_get_lit(ctx, 9);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    SetAPDULogging(show_apdu);

    // Init TLV tree
    const char *alr = "Root terminal TLV tree";
    struct tlvdb *tlvRoot = tlvdb_fixed(1, strlen(alr), (const unsigned char *)alr);

    // calc DDOL
    struct tlv *ddol_data_tlv = NULL;
    struct tlvdb *tmp_ext = NULL;
    struct tlv data_tlv = {
        .tag = 0x01,
        .len = datalen,
        .value = (uint8_t *)data,
    };

    if (dataMakeFromDDOL) {
        if (ParamLoadDefaults(tlvRoot) != PM3_SUCCESS) {
            tlvdb_free(tlvRoot);
            DropFieldEx(channel);
            SetAPDULogging(false);
            return PM3_ESOFT;
        }

        if (paramsLoadFromFile) {
            PrintAndLogEx(INFO, "Params loading from file...");
            ParamLoadFromJson(tlvRoot);
        };

        tmp_ext = tlvdb_external(0x9f49, datalen, data);
        ddol_data_tlv = dol_process((const struct tlv *)tmp_ext, tlvRoot, 0x01); // 0x01 - dummy tag
        if (!ddol_data_tlv) {
            PrintAndLogEx(ERR, "Can't create DDOL TLV.");
            tlvdb_free(tmp_ext);
            tlvdb_free(tlvRoot);
            SetAPDULogging(false);
            return PM3_ESOFT;
        }
    } else {
        if (paramsLoadFromFile) {
            PrintAndLogEx(WARNING, "Don't need to load parameters. Sending plain DDOL data...");
        }
        ddol_data_tlv = &data_tlv;
    }

    PrintAndLogEx(INFO, "DDOL data[%zu]: %s", ddol_data_tlv->len, sprint_hex(ddol_data_tlv->value, ddol_data_tlv->len));

    // exec
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    int res = EMVInternalAuthenticate(channel, leaveSignalON, data, datalen, buf, sizeof(buf), &len, &sw, NULL);
    SetAPDULogging(false);

    if (ddol_data_tlv != &data_tlv)
        free(ddol_data_tlv);

    tlvdb_free(tmp_ext);
    tlvdb_free(tlvRoot);

    if (sw)
        PrintAndLogEx(INFO, "APDU response status: %04x - %s", sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));

    if (res)
        return res;

    if (decodeTLV)
        TLVPrintFromBuffer(buf, len);

    return PM3_SUCCESS;
}

#define dreturn(n) { \
    free(pdol_data_tlv); \
    EMVFreeApplications(apps); \
    tlvdb_free(tlvRoot); \
    DropFieldEx( channel ); \
    SetAPDULogging(false); \
    return n; \
    }

static int InitTransactionParameters(struct tlvdb *tlvRoot, bool paramLoadJSON, enum TransactionType TrType, bool GenACGPO) {

    int res = ParamLoadDefaults(tlvRoot);
    if (res != PM3_SUCCESS) {
        return res;
    }

    if (paramLoadJSON) {
        PrintAndLogEx(INFO, "* * Transaction parameters loading from JSON...");
        ParamLoadFromJson(tlvRoot);
    }

    //9F66:(Terminal Transaction Qualifiers (TTQ)) len:4

    switch (TrType) {
        case TT_MSD:
            TLV_ADD(0x9F66, "\x86\x00\x00\x00"); // MSD
            break;
        // not standard for contactless. just for test.
        case TT_VSDC:
            TLV_ADD(0x9F66, "\x46\x00\x00\x00"); // VSDC
            break;
        case TT_QVSDCMCHIP:
            // qVSDC
            if (GenACGPO) {
                TLV_ADD(0x9F66, "\x26\x80\x00\x00");
            } else {
                TLV_ADD(0x9F66, "\x26\x00\x00\x00");
            }
            break;
        case TT_CDA:
            // qVSDC (VISA CDA not enabled)
            if (GenACGPO) {
                TLV_ADD(0x9F66, "\x26\x80\x00\x00");
            } else {
                TLV_ADD(0x9F66, "\x26\x00\x00\x00");
            }
            break;
        case TT_END:
        default:
            break;
    }
    return PM3_SUCCESS;
}

static void ProcessACResponseFormat1(struct tlvdb *tlvRoot, uint8_t *buf, size_t len, bool decodeTLV) {
    if (buf[0] == 0x80) {
        if (decodeTLV) {
            PrintAndLogEx(SUCCESS, "GPO response format 1:");
            TLVPrintFromBuffer(buf, len);
        }

        uint8_t elmlen = len - 2; // wo 0x80XX

        if (len < 4 + 2 || (elmlen - 2) % 4 || elmlen != buf[1]) {
            PrintAndLogEx(ERR, "GPO response format1 parsing error. length=%zu", len);
        } else {
            struct tlvdb *tlvElm = NULL;
            if (decodeTLV)
                PrintAndLogEx(NORMAL, "\n------------ Format1 decoded ------------");

            // CID (Cryptogram Information Data)
            tlvdb_change_or_add_node_ex(tlvRoot, 0x9f27, 1, &buf[2], &tlvElm);
            if (decodeTLV)
                TLVPrintFromTLV(tlvElm);

            // ATC (Application Transaction Counter)
            tlvdb_change_or_add_node_ex(tlvRoot, 0x9f36, 2, &buf[3], &tlvElm);
            if (decodeTLV)
                TLVPrintFromTLV(tlvElm);

            // AC (Application Cryptogram)
            tlvdb_change_or_add_node_ex(tlvRoot, 0x9f26, MIN(8, elmlen - 3), &buf[5], &tlvElm);
            if (decodeTLV)
                TLVPrintFromTLV(tlvElm);

            // IAD (Issuer Application Data) - optional
            if (len > 11 + 2) {
                tlvdb_change_or_add_node_ex(tlvRoot, 0x9f10, elmlen - 11, &buf[13], &tlvElm);
                if (decodeTLV)
                    TLVPrintFromTLV(tlvElm);
            }
            tlvdb_free(tlvElm);
        }
    } else {
        if (decodeTLV)
            TLVPrintFromBuffer(buf, len);
    }
}

static int CmdEMVExec(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv exec",
                  "Executes EMV contactless transaction",
                  "emv exec -sat    -> select card, execute MSD transaction, show APDU and TLV\n"
                  "emv exec -satc   -> select card, execute CDA transaction, show APDU and TLV\n");

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("s",  "select",   "Activate field and select card"),
        arg_lit0("a",  "apdu",     "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",      "TLV decode results"),
        arg_lit0("j",  "jload",    "Load transaction parameters from `emv_defparams.json` file"),
        arg_lit0(NULL, "force",    "Force search AID. Search AID instead of execute PPSE"),
        arg_rem("By default:",     "Transaction type - MSD"),
        arg_lit0(NULL, "qvsdc",    "Transaction type - qVSDC or M/Chip"),
        arg_lit0("c",  "qvsdccda", "Transaction type - qVSDC or M/Chip plus CDA (SDAD generation)"),
        arg_lit0("x",  "vsdc",     "Transaction type - VSDC. For test only. Not a standard behavior"),
        arg_lit0("g",  "acgpo",    "VISA. generate AC from GPO"),
        arg_lit0("w",  "wired",    "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool activateField = arg_get_lit(ctx, 1);
    bool show_apdu = arg_get_lit(ctx, 2);
    bool decodeTLV = arg_get_lit(ctx, 3);
    bool paramLoadJSON = arg_get_lit(ctx, 4);
    bool forceSearch = arg_get_lit(ctx, 5);

    enum TransactionType TrType = TT_MSD;

    if (arg_get_lit(ctx, 7)) {
        TrType = TT_QVSDCMCHIP;
    }

    if (arg_get_lit(ctx, 8)) {
        TrType = TT_CDA;
    }

    if (arg_get_lit(ctx, 9)) {
        TrType = TT_VSDC;
    }

    bool GenACGPO = arg_get_lit(ctx, 10);

    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 11)) {
        channel = CC_CONTACT;
    }

    Iso7816PrintChannel(channel);
    uint8_t psenum = (channel == CC_CONTACT) ? 1 : 2;
    bool use_t0 = arg_get_lit(ctx, 12);
    bool use_t1 = arg_get_lit(ctx, 13);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    if (IfPm3Smartcard() == false) {
        if (channel == CC_CONTACT) {
            PrintAndLogEx(WARNING, "PM3 does not have SMARTCARD support. Exiting.");
            return PM3_EDEVNOTSUPP;
        }
    }

    SetAPDULogging(show_apdu);

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    uint8_t AID[APDU_AID_LEN] = {0};
    size_t AIDlen = 0;
    uint8_t ODAiList[4096];
    size_t ODAiListLen = 0;

    int res;

    emv_application_t *apps = NULL;
    struct tlvdb *tlvRoot = NULL;
    struct tlv *pdol_data_tlv = NULL;

    // Application Selection
    // https://www.openscdp.org/scripts/tutorial/emv/applicationselection.html
    if (!forceSearch) {
        // PPSE
        PrintAndLogEx(NORMAL, "");
        PrintAndLogEx(INFO, "* PPSE.");
        SetAPDULogging(show_apdu);
        res = EMVSearchPSE(channel, activateField, true, psenum, decodeTLV, &apps, true, NULL);

        // check PPSE instead of PSE and vice versa
        if (res) {
            PrintAndLogEx(INFO, "Check PPSE instead of PSE and vice versa...");
            res = EMVSearchPSE(channel, false, true, psenum == 1 ? 2 : 1, decodeTLV, &apps, false, NULL);
        }

        // check PPSE and select application id
        if (!res) {
            EMVPrintApplications(apps);
            EMVSelectApplication(channel, apps, AID, &AIDlen);
        }
    }

    // Search
    if (!AIDlen) {
        PrintAndLogEx(INFO, "\n* Search AID in list.");
        SetAPDULogging(false);
        if (EMVSearch(channel, activateField, true, decodeTLV, &apps, false)) {
            dreturn(PM3_ERFTRANS);
        }

        // check search and select application id
        EMVPrintApplications(apps);
        EMVSelectApplication(channel, apps, AID, &AIDlen);
    }

    // Init TLV tree
    const char *alr = "Root terminal TLV tree";
    tlvRoot = tlvdb_fixed(1, strlen(alr), (const unsigned char *)alr);

    // check if we found EMV application on card
    if (!AIDlen) {
        PrintAndLogEx(WARNING, "Can't select AID. EMV AID not found");
        dreturn(PM3_ERFTRANS);
    }

    // Select
    PrintAndLogEx(INFO, "\n* Selecting AID:%s", sprint_hex_inrow(AID, AIDlen));
    SetAPDULogging(show_apdu);
    res = EMVSelect(channel, false, true, AID, AIDlen, buf, sizeof(buf), &len, &sw, tlvRoot);

    if (res) {
        PrintAndLogEx(WARNING, "Can't select AID (%d). Exit...", res);
        dreturn(PM3_ERFTRANS);
    }

    if (decodeTLV) {
        TLVPrintFromBuffer(buf, len);
    }
    PrintAndLogEx(INFO, "* Selected.");

    PrintAndLogEx(INFO, "\n* Init transaction parameters.");
    res = InitTransactionParameters(tlvRoot, paramLoadJSON, TrType, GenACGPO);
    if (res != PM3_SUCCESS) {
        dreturn(res);
    }
    TLVPrintFromTLV(tlvRoot); // TODO delete!!!

    PrintAndLogEx(INFO, "\n* Calc PDOL.");
    pdol_data_tlv = dol_process(tlvdb_get(tlvRoot, 0x9f38, NULL), tlvRoot, 0x83);
    if (!pdol_data_tlv) {
        PrintAndLogEx(ERR, "Error: can't create PDOL TLV.");
        dreturn(PM3_ESOFT);
    }

    size_t pdol_data_tlv_data_len;
    unsigned char *pdol_data_tlv_data = tlv_encode(pdol_data_tlv, &pdol_data_tlv_data_len);
    if (!pdol_data_tlv_data) {
        PrintAndLogEx(ERR, "Error: can't create PDOL data.");
        dreturn(PM3_ESOFT);
    }
    PrintAndLogEx(INFO, "PDOL data[%zu]: %s", pdol_data_tlv_data_len, sprint_hex(pdol_data_tlv_data, pdol_data_tlv_data_len));

    PrintAndLogEx(INFO, "\n* GPO.");
    struct tlvdb *gpo = NULL;
    res = EMVGPO(channel, true, pdol_data_tlv_data, pdol_data_tlv_data_len, buf, sizeof(buf), &len, &sw, &gpo);

    free(pdol_data_tlv_data);
    //free(pdol_data_tlv); --- free on exit.

    if (res) {
        PrintAndLogEx(ERR, "GPO error(%d): %4x. Exit...", res, sw);
        dreturn(PM3_ERFTRANS);
    }

    // process response template format 1 [id:80  2b AIP + x4b AFL] and format 2 [id:77 TLV]
    if (decodeTLV)
        TLVPrintFromTLV(gpo);
    tlvdb_add(tlvRoot, gpo);

    // extract PAN from track2
    {
        const struct tlv *track2 = tlvdb_get(tlvRoot, 0x57, NULL);
        if (!tlvdb_get(tlvRoot, 0x5a, NULL) && track2 && track2->len >= 8) {
            struct tlvdb *pan = GetPANFromTrack2(track2);
            if (pan) {
                tlvdb_add(tlvRoot, pan);

                const struct tlv *pantlv = tlvdb_get(tlvRoot, 0x5a, NULL);
                PrintAndLogEx(INFO, "\n* * Extracted PAN from track2: %s", sprint_hex(pantlv->value, pantlv->len));
            } else {
                PrintAndLogEx(WARNING, "\n* * WARNING: Can't extract PAN from track2.");
            }
        }
    }

    PrintAndLogEx(INFO, "\n* Read records from AFL.");
    const struct tlv *AFL = EMVGPOField(gpo, 0x94);

    if (!AFL || !AFL->len) {
        PrintAndLogEx(WARNING, "WARNING: AFL not found.");
    }

    while (AFL && AFL->len) {
        if (AFL->len % 4) {
            PrintAndLogEx(WARNING, "Warning: Wrong AFL length: %zu", AFL->len);
            break;
        }

        for (int i = 0; i < AFL->len / 4; i++) {
            uint8_t SFI = AFL->value[i * 4 + 0] >> 3;
            uint8_t SFIstart = AFL->value[i * 4 + 1];
            uint8_t SFIend = AFL->value[i * 4 + 2];
            uint8_t SFIoffline = AFL->value[i * 4 + 3];

            PrintAndLogEx(INFO, "* * SFI[%02x] start:%02x end:%02x offline count:%02x", SFI, SFIstart, SFIend, SFIoffline);
            if (SFI == 0 || SFI == 31 || SFIstart == 0 || SFIstart > SFIend) {
                PrintAndLogEx(WARNING, "SFI ERROR! Skipped...");
                continue;
            }

            for (int n = SFIstart; n <= SFIend; n++) {
                PrintAndLogEx(INFO, "* * * SFI[%02x] %d", SFI, n);

                res = EMVReadRecord(channel, true, SFI, n, buf, sizeof(buf), &len, &sw, tlvRoot);
                if (res) {
                    PrintAndLogEx(WARNING, "Error SFI[%02x]. APDU error %4x", SFI, sw);
                    continue;
                }

                if (decodeTLV) {
                    TLVPrintFromBuffer(buf, len);
                    PrintAndLogEx(NORMAL, "");
                }

                // Build Input list for Offline Data Authentication
                // EMV 4.3 book3 10.3, page 96
                if (SFIoffline > 0) {
                    if (SFI < 11) {
                        const unsigned char *abuf = buf;
                        size_t elmlen = len;
                        struct tlv e;
                        if (tlv_parse_tl(&abuf, &elmlen, &e)) {
                            memcpy(&ODAiList[ODAiListLen], &buf[len - elmlen], elmlen);
                            ODAiListLen += elmlen;
                        } else {
                            PrintAndLogEx(WARNING, "Error SFI[%02x]. Creating input list for Offline Data Authentication error.", SFI);
                        }
                    } else {
                        memcpy(&ODAiList[ODAiListLen], buf, len);
                        ODAiListLen += len;
                    }

                    SFIoffline--;
                }
            }
        }

        break;
    }

    // copy Input list for Offline Data Authentication
    if (ODAiListLen) {
        struct tlvdb *oda = tlvdb_fixed(0x21, ODAiListLen, ODAiList); // not a standard tag
        tlvdb_add(tlvRoot, oda);
        PrintAndLogEx(INFO, "* Input list for Offline Data Authentication added to TLV. len=%zu \n", ODAiListLen);
    }

    // get AIP
    uint16_t AIP = 0;
    const struct tlv *AIPtlv = EMVGPOField(gpo, 0x82);
    if (AIPtlv) {
        AIP = AIPtlv->value[0] + AIPtlv->value[1] * 0x100;
        PrintAndLogEx(INFO, "* * AIP=%04x", AIP);
    } else {
        PrintAndLogEx(ERR, "Can't find AIP.");
    }

    // SDA
    if (AIP & 0x0040) {
        PrintAndLogEx(INFO, "\n* SDA");
        trSDA(tlvRoot);
    }

    // DDA
    if (AIP & 0x0020) {
        PrintAndLogEx(INFO, "\n* DDA");
        trDDA(channel, decodeTLV, tlvRoot);
    }

    // transaction check

    // qVSDC
    if (TrType == TT_QVSDCMCHIP || TrType == TT_CDA) {
        // 9F26: Application Cryptogram
        const struct tlv *AC = tlvdb_get(tlvRoot, 0x9F26, NULL);
        if (AC) {
            PrintAndLogEx(INFO, "\n--> qVSDC transaction.");
            PrintAndLogEx(INFO, "* AC path");

            // 9F36: Application Transaction Counter (ATC)
            const struct tlv *ATC = tlvdb_get(tlvRoot, 0x9F36, NULL);
            if (ATC) {

                // 9F10: Issuer Application Data - optional
                const struct tlv *IAD = tlvdb_get(tlvRoot, 0x9F10, NULL);

                // print AC data
                PrintAndLogEx(INFO, "ATC: %s", sprint_hex(ATC->value, ATC->len));
                PrintAndLogEx(INFO, "AC: %s", sprint_hex(AC->value, AC->len));
                if (IAD) {
                    PrintAndLogEx(INFO, "IAD: %s", sprint_hex(IAD->value, IAD->len));

                    // https://mst-company.ru/blog/ekvajring-emv-tranzaktsiya-emv-transaction-flow-chast-4-pdol-i-beskontaktnye-karty-osobennosti-qvsdc-i-quics
                    if (IAD->value[0] == 0x1f) {
                        PrintAndLogEx(INFO, "    Key index:  0x%02x", IAD->value[2]);
                        PrintAndLogEx(INFO, "    Crypto ver: 0x%02x(%03d)", IAD->value[1], IAD->value[1]);
                        PrintAndLogEx(INFO, "    CVR: %s", sprint_hex(&IAD->value[3], 5));
                        struct tlvdb *cvr = tlvdb_fixed(0x20, 5, &IAD->value[3]);
                        TLVPrintFromTLVLev(cvr, 1);
                        PrintAndLogEx(INFO, "    IDD option id: 0x%02x", IAD->value[8]);
                        PrintAndLogEx(INFO, "    IDD: %s", sprint_hex(&IAD->value[9], 23));

                    } else if (IAD->len >= IAD->value[0] + 1) {
                        PrintAndLogEx(INFO, "    Key index:  0x%02x", IAD->value[1]);
                        PrintAndLogEx(INFO, "    Crypto ver: 0x%02x(%03d)", IAD->value[2], IAD->value[2]);
                        PrintAndLogEx(INFO, "    CVR: %s", sprint_hex(&IAD->value[3], IAD->value[0] - 2));
                        struct tlvdb *cvr = tlvdb_fixed(0x20, IAD->value[0] - 2, &IAD->value[3]);
                        TLVPrintFromTLVLev(cvr, 1);

                        if (IAD->len >= 8) {
                            int iddLen = IAD->value[7];
                            PrintAndLogEx(NORMAL, "    IDD length: %d", iddLen);
                            if (iddLen >= 1) {
                                PrintAndLogEx(NORMAL, "    IDD option id: 0x%02x", IAD->value[8]);
                            }

                            if (iddLen >= 2) {
                                PrintAndLogEx(NORMAL, "    IDD: %s", sprint_hex(&IAD->value[9], iddLen - 1));
                            }
                        }
                    }
                } else {
                    PrintAndLogEx(WARNING, "WARNING: IAD not found.");
                }

            } else {
                PrintAndLogEx(WARNING, "Warning AC: Application Transaction Counter (ATC) not found.");
            }
        }
    }

    // Mastercard M/CHIP
    if (GetCardPSVendor(AID, AIDlen) == CV_MASTERCARD && (TrType == TT_QVSDCMCHIP || TrType == TT_CDA)) {

        const struct tlv *CDOL1 = tlvdb_get(tlvRoot, 0x8c, NULL);
        if (CDOL1 && GetCardPSVendor(AID, AIDlen) == CV_MASTERCARD) { // and m/chip transaction flag
            PrintAndLogEx(INFO, "\n--> Mastercard M/Chip transaction.");

            PrintAndLogEx(INFO, "* * Generate challenge");
            res = EMVGenerateChallenge(channel, true, buf, sizeof(buf), &len, &sw, tlvRoot);
            if (res) {
                PrintAndLogEx(ERR, "Error GetChallenge. APDU error %4x", sw);
                dreturn(PM3_ERFTRANS);
            }

            if (len < 4) {
                PrintAndLogEx(ERR, "Error GetChallenge. Wrong challenge length %zu", len);
                dreturn(PM3_ESOFT);
            }

            // ICC Dynamic Number
            struct tlvdb *ICCDynN = tlvdb_fixed(0x9f4c, len, buf);
            tlvdb_add(tlvRoot, ICCDynN);
            if (decodeTLV) {
                PrintAndLogEx(INFO, "\n* * ICC Dynamic Number:");
                TLVPrintFromTLV(ICCDynN);
            }

            PrintAndLogEx(INFO, "* * Calc CDOL1");
            struct tlv *cdol_data_tlv = dol_process(tlvdb_get(tlvRoot, 0x8c, NULL), tlvRoot, 0x01); // 0x01 - dummy tag
            if (!cdol_data_tlv) {
                PrintAndLogEx(ERR, "Error: can't create CDOL1 TLV.");
                dreturn(PM3_ESOFT);
            }

            PrintAndLogEx(INFO, "CDOL1 data[%zu]: %s", cdol_data_tlv->len, sprint_hex(cdol_data_tlv->value, cdol_data_tlv->len));

            PrintAndLogEx(INFO, "* * AC1");
            // EMVAC_TC + EMVAC_CDAREQ --- to get SDAD
            res = EMVAC(channel, true, (TrType == TT_CDA) ? EMVAC_TC + EMVAC_CDAREQ : EMVAC_TC, (uint8_t *)cdol_data_tlv->value, cdol_data_tlv->len, buf, sizeof(buf), &len, &sw, tlvRoot);
            if (res) {
                PrintAndLogEx(ERR, "AC1 error(%d): %4x. Exit...", res, sw);
                dreturn(PM3_ERFTRANS);
            }

            if (decodeTLV) {
                TLVPrintFromBuffer(buf, len);
            }

            // CDA
            PrintAndLogEx(INFO, "\n* CDA:");
            struct tlvdb *ac_tlv = tlvdb_parse_multi(buf, len);
            if (tlvdb_get(ac_tlv, 0x9f4b, NULL)) {
                res = trCDA(tlvRoot, ac_tlv, pdol_data_tlv, cdol_data_tlv);
                if (res) {
                    PrintAndLogEx(WARNING, "CDA error (%d)", res);
                }
            } else {
                PrintAndLogEx(INFO, "\n* Signed Dynamic Application Data (0x9f4b) not present");
            }

            free(ac_tlv);
            free(cdol_data_tlv);

            PrintAndLogEx(INFO, "\n* M/Chip transaction result:");
            // 9F27: Cryptogram Information Data (CID)
            const struct tlv *CID = tlvdb_get(tlvRoot, 0x9F27, NULL);
            if (CID) {
                emv_tag_dump(CID, 1);
                PrintAndLogEx(INFO, "------------------------------");

                if (CID->len) {
                    switch (CID->value[0] & EMVAC_AC_MASK) {
                        case EMVAC_AAC:
                            PrintAndLogEx(INFO, "Transaction DECLINED.");
                            break;
                        case EMVAC_TC:
                            PrintAndLogEx(INFO, "Transaction approved OFFLINE.");
                            break;
                        case EMVAC_ARQC:
                            PrintAndLogEx(INFO, "Transaction approved ONLINE.");
                            break;
                        default:
                            PrintAndLogEx(WARNING, "Warning: CID transaction code error %2x", CID->value[0] & EMVAC_AC_MASK);
                            break;
                    }
                } else {
                    PrintAndLogEx(WARNING, "Warning: Wrong CID length %zu", CID->len);
                }
            } else {
                PrintAndLogEx(WARNING, "Warning: CID(9F27) not found.");
            }

        }
    }

    // MSD
    if (AIP & 0x8000 && TrType == TT_MSD) {
        PrintAndLogEx(INFO, "\n--> MSD transaction.");

        PrintAndLogEx(INFO, "* MSD dCVV path. Check dCVV");

        const struct tlv *track2 = tlvdb_get(tlvRoot, 0x57, NULL);
        if (track2) {
            PrintAndLogEx(INFO, "Track2: %s", sprint_hex(track2->value, track2->len));

            struct tlvdb *dCVV = GetdCVVRawFromTrack2(track2);
            PrintAndLogEx(INFO, "dCVV raw data:");
            TLVPrintFromTLV(dCVV);

            if (GetCardPSVendor(AID, AIDlen) == CV_MASTERCARD) {
                PrintAndLogEx(INFO, "\n* Mastercard calculate UDOL");

                // UDOL (9F69)
                const struct tlv *UDOL = tlvdb_get(tlvRoot, 0x9F69, NULL);
                // UDOL(9F69) default: 9F6A (Unpredictable number) 4 bytes
                const struct tlv defUDOL = {
                    .tag = 0x01,
                    .len = 3,
                    .value = (uint8_t *)"\x9f\x6a\x04",
                };
                if (!UDOL) {
                    PrintAndLogEx(INFO, "Use default UDOL.");
                }

                struct tlv *udol_data_tlv = dol_process(UDOL ? UDOL : &defUDOL, tlvRoot, 0x01); // 0x01 - dummy tag
                if (!udol_data_tlv) {
                    PrintAndLogEx(ERR, "Error: can't create UDOL TLV.");
                    dreturn(PM3_ESOFT);
                }

                PrintAndLogEx(INFO, "UDOL data[%zu]: %s", udol_data_tlv->len, sprint_hex(udol_data_tlv->value, udol_data_tlv->len));

                PrintAndLogEx(INFO, "\n* Mastercard compute cryptographic checksum(UDOL)");

                res = MSCComputeCryptoChecksum(channel, true, (uint8_t *)udol_data_tlv->value, udol_data_tlv->len, buf, sizeof(buf), &len, &sw, tlvRoot);
                if (res) {
                    PrintAndLogEx(ERR, "Error Compute Crypto Checksum. APDU error %4x", sw);
                    free(udol_data_tlv);
                    dreturn(PM3_ESOFT);
                }

                // Mastercard compute cryptographic checksum result
                TLVPrintFromBuffer(buf, len);
                PrintAndLogEx(NORMAL, "");

                free(udol_data_tlv);

            }
        } else {
            PrintAndLogEx(ERR, "Error MSD: Track2 data not found.");
        }
    }

    // VSDC
    if (GetCardPSVendor(AID, AIDlen) == CV_VISA && (TrType == TT_VSDC || TrType == TT_CDA)) {
        PrintAndLogEx(INFO, "\n--> VSDC transaction.");

        PrintAndLogEx(INFO, "* * Calc CDOL1");
        struct tlv *cdol1_data_tlv = dol_process(tlvdb_get(tlvRoot, 0x8c, NULL), tlvRoot, 0x01); // 0x01 - dummy tag
        if (!cdol1_data_tlv) {
            PrintAndLogEx(ERR, "Error: can't create CDOL1 TLV.");
            dreturn(PM3_ESOFT);
        }

        PrintAndLogEx(INFO, "CDOL1 data[%zu]: %s", cdol1_data_tlv->len, sprint_hex(cdol1_data_tlv->value, cdol1_data_tlv->len));

        PrintAndLogEx(INFO, "* * AC1");
        // EMVAC_TC + EMVAC_CDAREQ --- to get SDAD
        res = EMVAC(channel, true, (TrType == TT_CDA) ? EMVAC_TC + EMVAC_CDAREQ : EMVAC_TC, (uint8_t *)cdol1_data_tlv->value, cdol1_data_tlv->len, buf, sizeof(buf), &len, &sw, tlvRoot);
        if (res) {
            PrintAndLogEx(ERR, "AC1 error(%d): %4x. Exit...", res, sw);
            free(cdol1_data_tlv);
            dreturn(PM3_ERFTRANS);
        }

        // process Format1 (0x80) and print Format2 (0x77)
        ProcessACResponseFormat1(tlvRoot, buf, len, decodeTLV);

        uint8_t CID = 0;
        tlvdb_get_uint8(tlvRoot, 0x9f27, &CID);

        // AC1 print result
        PrintAndLogEx(NORMAL, "");
        if ((CID & EMVAC_AC_MASK) == EMVAC_AAC)     PrintAndLogEx(INFO, "AC1 result: AAC (Transaction declined)");
        if ((CID & EMVAC_AC_MASK) == EMVAC_TC)      PrintAndLogEx(INFO, "AC1 result: TC (Transaction approved)");
        if ((CID & EMVAC_AC_MASK) == EMVAC_ARQC)    PrintAndLogEx(INFO, "AC1 result: ARQC (Online authorisation requested)");
        if ((CID & EMVAC_AC_MASK) == EMVAC_AC_MASK) PrintAndLogEx(INFO, "AC1 result: RFU");

        // decode Issuer Application Data (IAD)
        uint8_t CryptoVersion = 0;
        const struct tlv *IAD = tlvdb_get(tlvRoot, 0x9f10, NULL);
        if (IAD && (IAD->len > 1)) {
            PrintAndLogEx(INFO, "\n* * Issuer Application Data (IAD):");
            uint8_t VDDlen = IAD->value[0]; // Visa discretionary data length
            uint8_t IDDlen = 0;             // Issuer discretionary data length
            PrintAndLogEx(INFO, "IAD length: %zu", IAD->len);
            PrintAndLogEx(INFO, "VDDlen: %d", VDDlen);

            if (VDDlen < IAD->len - 1) {
                IDDlen = IAD->value[VDDlen + 1];
            }
            PrintAndLogEx(INFO, "IDDlen: %d", IDDlen);

            uint8_t DerivKeyIndex = IAD->value[1];
            CryptoVersion = IAD->value[2];

            PrintAndLogEx(INFO, "CryptoVersion: %d", CryptoVersion);
            PrintAndLogEx(INFO, "DerivKeyIndex: %d", DerivKeyIndex);

            // Card Verification Results (CVR) decode
            if ((VDDlen - 2) > 0) {
                uint8_t CVRlen = IAD->value[3];
                if (CVRlen == (VDDlen - 2 - 1)) {
                    PrintAndLogEx(INFO, "CVR length: %d", CVRlen);
                    PrintAndLogEx(INFO, "CVR: %s", sprint_hex(&IAD->value[4], CVRlen));
                } else {
                    PrintAndLogEx(WARNING, "Wrong CVR length! CVR: %s", sprint_hex(&IAD->value[3], VDDlen - 2));
                }
            }

            if (IDDlen) {
                PrintAndLogEx(INFO, "IDD: %s", sprint_hex(&IAD->value[VDDlen + 1], IDDlen));
            }

        } else {
            PrintAndLogEx(WARNING, "Issuer Application Data (IAD) not found.");
        }

        PrintAndLogEx(INFO, "\n* * Processing online request");

        // authorization response code from acquirer
        const char HostResponse[] = "00"; // 0x3030
        size_t HostResponseLen = sizeof(HostResponse) - 1;

        PrintAndLogEx(INFO, "Host Response: `%s`", HostResponse);

        tlvdb_change_or_add_node(tlvRoot, 0x8a, HostResponseLen, (const unsigned char *)HostResponse);

        if (CryptoVersion == 10) {
            PrintAndLogEx(INFO, "\n* * Generate ARPC");

            // Application Cryptogram (AC)
            const struct tlv *AC = tlvdb_get(tlvRoot, 0x9f26, NULL);
            if (AC && (AC->len > 0)) {
                PrintAndLogEx(INFO, "AC: %s", sprint_hex(AC->value, AC->len));

                size_t rawARPClen = AC->len;
                uint8_t rawARPC[rawARPClen];
                memcpy(rawARPC, AC->value, AC->len);
                for (int i = 0; (i < HostResponseLen) && (i < rawARPClen); i++) {
                    rawARPC[i] ^= HostResponse[i];
                }
                PrintAndLogEx(INFO, "raw ARPC: %s", sprint_hex(rawARPC, rawARPClen));

                // here must be calculation of ARPC, but we don't know a bank keys.
                PrintAndLogEx(INFO, "ARPC: n/a");

            } else {
                PrintAndLogEx(WARNING, "Application Cryptogram (AC) not found.");
            }
            // here must be external authenticate, but we don't know ARPC
        }

        // needs to send AC2 command (res == ARQC)
        if ((CID & EMVAC_AC_MASK) == EMVAC_ARQC) {
            PrintAndLogEx(INFO, "\n* * Calc CDOL2");
            struct tlv *cdol2_data_tlv = dol_process(tlvdb_get(tlvRoot, 0x8d, NULL), tlvRoot, 0x01); // 0x01 - dummy tag
            if (!cdol2_data_tlv) {
                PrintAndLogEx(ERR, "Error: can't create CDOL2 TLV.");
                free(cdol1_data_tlv);
                dreturn(PM3_ESOFT);
            }

            PrintAndLogEx(INFO, "CDOL2 data[%zu]: %s", cdol2_data_tlv->len, sprint_hex(cdol2_data_tlv->value, cdol2_data_tlv->len));
            //PrintAndLogEx(INFO, "* * AC2");
            // here must be AC2, but we don't make external authenticate (
            /*          // AC2
                        PRINT_INDENT(level);
                        if ((CID & EMVAC_AC2_MASK) == EMVAC_AAC2)     PrintAndLogEx(INFO, "\tAC2: AAC (Transaction declined)");
                        if ((CID & EMVAC_AC2_MASK) == EMVAC_TC2)      PrintAndLogEx(INFO, "\tAC2: TC (Transaction approved)");
                        if ((CID & EMVAC_AC2_MASK) == EMVAC_ARQC2)    PrintAndLogEx(INFO, "\tAC2: not requested (ARQC)");
                        if ((CID & EMVAC_AC2_MASK) == EMVAC_AC2_MASK) PrintAndLogEx(INFO, "\tAC2: RFU");
            */
            free(cdol2_data_tlv);
        }
        free(cdol1_data_tlv);
    }

    DropFieldEx(channel);

    // Destroy TLV's
    free(pdol_data_tlv);

    EMVFreeApplications(apps);
    tlvdb_free(tlvRoot);

    PrintAndLogEx(SUCCESS, "\n* Transaction completed.");
    SetAPDULogging(false);
    return PM3_SUCCESS;
}

static int emv_scan_save_application(json_t *root, const emv_application_t *selected) {
    if (JsonSaveBufAsHex(root, "$.Application.AID", (uint8_t *)selected->aid, selected->aid_len))
        return PM3_EFILE;

    // A merged file may still name the previous application's kernel.
    json_object_del(json_object_get(root, "Application"), "KernelID");
    if (selected->from_ppse && selected->has_kernel_id && selected->kernel_id_len &&
            JsonSaveBufAsHex(root, "$.Application.KernelID", (uint8_t *)selected->kernel_id, selected->kernel_id_len))
        return PM3_EFILE;
    return PM3_SUCCESS;
}

static int emv_scan_save_response(json_t *root, json_t *obj, const char *path, const uint8_t *buf, size_t len, bool extract) {
    // The JSON format expects one complete template per response. EMV padding
    // is accepted here as everywhere else in the reader.
    struct tlvdb *db = tlvdb_parse_emv(buf, len);
    if (!db) {
        PrintAndLogEx(ERR, "Cannot represent %s as a single TLV template. Scan not saved", path);
        return PM3_EWRONGANSWER;
    }
    int res = extract ? JsonSaveTLVTree(root, obj, path, db) : JsonSaveTLVTreeElm(obj, path, db, true, true, false);
    tlvdb_free(db);
    if (res || !json_is_object(json_path_get(obj, path))) {
        PrintAndLogEx(ERR, "Cannot save %s. Scan not saved", path);
        return PM3_EFILE;
    }
    return PM3_SUCCESS;
}

static int CmdEMVScan(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv scan",
                  "Scan EMV card and save it contents to a file.\n"
                  "It executes EMV contactless transaction and saves result to a file which can be used for emulation\n",
                  "emv scan -at -> scan MSD transaction mode and show APDU and TLV\n"
                  "emv scan -c -> scan CDA transaction mode\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("a",  "apdu",     "Show APDU requests and responses"),
        arg_lit0("t",  "tlv",      "TLV decode results"),
        arg_lit0("e",  "extract",  "Extract TLV elements and fill Application Data"),
        arg_lit0("j",  "jload",    "Load transaction parameters from `emv_defparams.json` file"),
        arg_rem("By default:",     "Transaction type - MSD"),
        arg_lit0(NULL,  "qvsdc",   "Transaction type - qVSDC or M/Chip"),
        arg_lit0("c",  "qvsdccda", "Transaction type - qVSDC or M/Chip plus CDA (SDAD generation)"),
        arg_lit0("x",  "vsdc",     "Transaction type - VSDC. For test only. Not a standard behavior"),
        arg_lit0("g",  "acgpo",    "VISA. generate AC from GPO"),
        arg_lit0("m",  "merge",    "Merge output file with card's data. (warning: the file may be corrupted!)"),
        arg_lit0("w",  "wired",    "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_str1(NULL,  NULL,      "<fn>", "JSON output file name"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool show_apdu = arg_get_lit(ctx, 1);
    bool decodeTLV = arg_get_lit(ctx, 2);
    bool extractTLVElements = arg_get_lit(ctx, 3);
    bool paramLoadJSON = arg_get_lit(ctx, 4);

    enum TransactionType TrType = TT_MSD;
    if (arg_get_lit(ctx, 6)) {
        TrType = TT_QVSDCMCHIP;
    }
    if (arg_get_lit(ctx, 7)) {
        TrType = TT_CDA;
    }
    if (arg_get_lit(ctx, 8)) {
        TrType = TT_VSDC;
    }

    bool GenACGPO = arg_get_lit(ctx, 9);
    bool MergeJSON = arg_get_lit(ctx, 10);

    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 11)) {
        channel = CC_CONTACT;
    }

    Iso7816PrintChannel(channel);

    uint8_t psenum = (channel == CC_CONTACT) ? 1 : 2;

    uint8_t filename[FILE_PATH_SIZE] = {0};
    int filenamelen = sizeof(filename) - 1; // CLIGetStrWithReturn does not guarantee string to be null-terminated
    CLIGetStrWithReturn(ctx, 12, filename, &filenamelen);

    bool use_t0 = arg_get_lit(ctx, 13);
    bool use_t1 = arg_get_lit(ctx, 14);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    if (IfPm3Smartcard() == false) {
        if (channel == CC_CONTACT) {
            PrintAndLogEx(WARNING, "PM3 does not have SMARTCARD support, exiting");
            return PM3_EDEVNOTSUPP;
        }
    }

    uint8_t AID[APDU_AID_LEN] = {0};
    size_t AIDlen = 0;
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint8_t ODAI_list[4096];
    size_t ODAI_listlen = 0;
    uint16_t sw = 0;
    int res;

    json_t *root;
    json_error_t error;

    // current path + file name
    if (MergeJSON) {

        root = json_load_file((char *)filename, 0, &error);
        if (!root) {
            PrintAndLogEx(ERR, "Json error on line %d: %s", error.line, error.text);
            return PM3_EFILE;
        }

        if (!json_is_object(root)) {
            PrintAndLogEx(ERR, "Invalid json format. root must be an object");
            json_decref(root);
            return PM3_EFILE;
        }
    } else {
        root = json_object();
        if (!root)
            return PM3_EMALLOC;
    }

    bool old_logging = GetAPDULogging();
    emv_application_t *apps = NULL;
    struct tlvdb *tlvRoot = NULL;
    SetAPDULogging(show_apdu);

    // drop field at start
    DropFieldEx(channel);

    JsonSaveStr(root, "$.File.Created", "proxmark3 `emv scan`");

    if (channel == CC_CONTACTLESS) {
        // iso 14443 select
        PrintAndLogEx(INFO, "GET UID, ATS");

        iso14a_card_select_t card;
        if (Hf14443_4aGetCardData(&card) != PM3_SUCCESS) {
            res = PM3_ERFTRANS;
            goto out;
        }

        JsonSaveStr(root, "$.Card.Contactless.Communication", "iso14443-4a");
        JsonSaveBufAsHex(root, "$.Card.Contactless.UID", (uint8_t *)&card.uid, card.uidlen);
        JsonSaveHex(root, "$.Card.Contactless.ATQA", card.atqa[0] + (card.atqa[1] << 2), 2);
        JsonSaveHex(root, "$.Card.Contactless.SAK", card.sak, 0);
        JsonSaveBufAsHex(root, "$.Card.Contactless.ATS", (uint8_t *)card.ats, card.ats_len);
    } else {
        PrintAndLogEx(INFO, "GET ATR");

        smart_card_atr_t card = {0};
        smart_select(true, &card);
        if (!card.atr_len) {
            PrintAndLogEx(ERR, "Can't get ATR from a smart card.");
            res = PM3_ERFTRANS;
            goto out;
        }

        JsonSaveStr(root, "$.Card.Contact.Communication", "iso7816");
        JsonSaveBufAsHex(root, "$.Card.Contact.ATR", (uint8_t *)card.atr, card.atr_len);
    }

    // EMV PPSE
    PrintAndLogEx(INFO, "PPSE");
    res = EMVSelectPSE(channel, true, true, 2, buf, sizeof(buf), &len, &sw);

    if (res != PM3_SUCCESS && res != PM3_EAPDU_FAIL)
        goto out;
    if (!res && sw == ISO7816_OK) {
        if (decodeTLV)
            TLVPrintFromBuffer(buf, len);

        JsonSaveBufAsHex(root, "$.PPSE.AID", (uint8_t *)"2PAY.SYS.DDF01", 14);

        res = emv_scan_save_response(root, root, "$.PPSE.FCITemplate", buf, len, extractTLVElements);
        if (res != PM3_SUCCESS)
            goto out;
    }

    res = EMVSearchPSE(channel, false, true, psenum, decodeTLV, &apps, false, NULL);

    // check PPSE and select application id
    if (!res) {
        EMVPrintApplications(apps);
    } else if (res != PM3_EAPDU_FAIL && res != PM3_ENODATA) {
        goto out;
    } else {
        // EMV SEARCH with AID list
        SetAPDULogging(false);
        PrintAndLogEx(INFO, "AID search.");
        res = EMVSearch(channel, false, true, decodeTLV, &apps, false);
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(ERR, "Application search failed (error %d)", res);
            goto out;
        }

        // check search and select application id
        EMVPrintApplications(apps);
    }

    // EMV SELECT application
    SetAPDULogging(show_apdu);
    const emv_application_t *selected = EMVChooseApplication(channel, apps);
    if (!selected) {
        PrintAndLogEx(INFO, "Can't select AID. EMV AID not found, exiting...");
        res = PM3_ENODATA;
        goto out;
    }
    AIDlen = selected->aid_len;
    memcpy(AID, selected->aid, AIDlen);
    res = emv_scan_save_application(root, selected);
    if (res != PM3_SUCCESS)
        goto out;

    // Init TLV tree
    const char *alr = "Root terminal TLV tree";
    tlvRoot = tlvdb_fixed(1, strlen(alr), (const unsigned char *)alr);
    if (!tlvRoot) {
        res = PM3_EMALLOC;
        goto out;
    }

    // EMV SELECT applet

    PrintAndLogEx(INFO, "Selecting AID: " _GREEN_("%s"), sprint_hex_inrow(AID, AIDlen));
    SetAPDULogging(show_apdu);
    res = EMVSelect(channel, false, true, AID, AIDlen, buf, sizeof(buf), &len, &sw, tlvRoot);

    if (res) {
        PrintAndLogEx(ERR, "Can't select AID (%d), exiting...", res);
        goto out;
    }

    if (decodeTLV)
        TLVPrintFromBuffer(buf, len);

    const struct tlv *name = EMVApplicationName(tlvdb_elm_get_next(tlvRoot));
    if (!name || name->len != AIDlen || memcmp(name->value, AID, AIDlen)) {
        PrintAndLogEx(ERR, "Application SELECT returned a missing or mismatched DF name. Scan not saved");
        res = PM3_EWRONGANSWER;
        goto out;
    }

    // save mode
    if (tlvdb_get(tlvRoot, 0x9f38, NULL)) {
        JsonSaveStr(root, "$.Application.Mode", TransactionTypeStr[TrType]);
    }

    res = emv_scan_save_response(root, root, "$.Application.FCITemplate", buf, len, extractTLVElements);
    if (res != PM3_SUCCESS)
        goto out;

    // create transaction parameters
    PrintAndLogEx(INFO, "Init transaction parameters");
    res = InitTransactionParameters(tlvRoot, paramLoadJSON, TrType, GenACGPO);
    if (res != PM3_SUCCESS)
        goto out;

    PrintAndLogEx(INFO, "Calc PDOL");
    struct tlv *pdol_data_tlv = dol_process(tlvdb_get(tlvRoot, 0x9f38, NULL), tlvRoot, 0x83);
    if (!pdol_data_tlv) {
        PrintAndLogEx(ERR, "Can't create PDOL TLV");
        res = PM3_ESOFT;
        goto out;
    }

    size_t pdol_data_tlv_data_len;
    unsigned char *pdol_data_tlv_data = tlv_encode(pdol_data_tlv, &pdol_data_tlv_data_len);
    if (!pdol_data_tlv_data) {
        PrintAndLogEx(ERR, "Can't create PDOL data");
        free(pdol_data_tlv);
        res = PM3_ESOFT;
        goto out;
    }
    PrintAndLogEx(INFO, "PDOL data[%zu]: %s", pdol_data_tlv_data_len, sprint_hex(pdol_data_tlv_data, pdol_data_tlv_data_len));

    PrintAndLogEx(INFO, "GPO");
    struct tlvdb *gpo = NULL;
    res = EMVGPO(channel, true, pdol_data_tlv_data, pdol_data_tlv_data_len, buf, sizeof(buf), &len, &sw, &gpo);

    free(pdol_data_tlv_data);
    free(pdol_data_tlv);

    if (res) {
        PrintAndLogEx(ERR, "GPO error(%d): %4x, exiting...", res, sw);
        goto out;
    }
    if (decodeTLV)
        TLVPrintFromTLV(gpo);
    tlvdb_add(tlvRoot, gpo);
    if (!EMVCheckGPOContext(gpo, EMVApplicationContext(channel, selected))) {
        res = PM3_EWRONGANSWER;
        goto out;
    }

    res = emv_scan_save_response(root, root, "$.Application.GPO", buf, len, extractTLVElements);
    if (res != PM3_SUCCESS)
        goto out;

    const struct tlv *AFL = EMVGPOField(gpo, 0x94);
    if (JsonSaveTLVValue(root, "$.ApplicationData.AIP", tlvdb_find_full(gpo, 0x82)) ||
            (AFL && JsonSaveTLVValue(root, "$.ApplicationData.AFL", tlvdb_find_full(gpo, 0x94)))) {
        res = PM3_EFILE;
        goto out;
    }

    PrintAndLogEx(INFO, "Read records from AFL");

    while (AFL && AFL->len) {
        if (AFL->len % 4) {
            PrintAndLogEx(ERR, "Wrong AFL length: %zu", AFL->len);
            res = PM3_EWRONGANSWER;
            goto out;
        }

        json_t *sfijson = json_path_get(root, "$.Application.Records");
        if (!sfijson) {
            json_t *app = json_path_get(root, "$.Application");
            json_object_set_new(app, "Records", json_array());

            sfijson = json_path_get(root, "$.Application.Records");
        }

        if (!json_is_array(sfijson)) {
            PrintAndLogEx(ERR, "Internal logic error. `$.Application.Records` is not an array.");
            res = PM3_EFILE;
            goto out;
        }

        for (int i = 0; i < AFL->len / 4; i++) {
            uint8_t SFI = AFL->value[i * 4 + 0] >> 3;
            uint8_t SFIstart = AFL->value[i * 4 + 1];
            uint8_t SFIend = AFL->value[i * 4 + 2];
            uint8_t SFIoffline = AFL->value[i * 4 + 3];
            bool first_time = SFIoffline;

            PrintAndLogEx(INFO, "   SFI[%02x] start:%02x end:%02x offline:%02x", SFI, SFIstart, SFIend, SFIoffline);
            if (SFI == 0 || SFI == 31 || SFIstart == 0 || SFIstart > SFIend) {
                PrintAndLogEx(ERR, "Invalid AFL entry for SFI %u", SFI);
                res = PM3_EWRONGANSWER;
                goto out;
            }

            for (int n = SFIstart; n <= SFIend; n++) {
                PrintAndLogEx(INFO, "     SFI[%02x] %d", SFI, n);

                res = EMVReadRecord(channel, true, SFI, n, buf, sizeof(buf), &len, &sw, tlvRoot);
                struct tlvdb *record = NULL;
                if (res == PM3_SUCCESS)
                    res = EMVDecodeApplicationRecord(SFI, buf, len, &record);
                tlvdb_free(record);
                if (res != PM3_SUCCESS) {
                    PrintAndLogEx(ERR, "Missing or invalid SFI %u record %d (error %d, status %04X). Scan not saved", SFI, n, res, sw);
                    goto out;
                }

                // Build Input list for Offline Data Authentication
                // EMV 4.3 book3 10.3, page 96
                if (first_time && SFIoffline) {
                    if (len > sizeof(ODAI_list) - ODAI_listlen) {
                        PrintAndLogEx(ERR, "Offline authentication data too long. Scan not saved");
                        res = PM3_EWRONGANSWER;
                        goto out;
                    }
                    if (SFI < 11) {
                        const unsigned char *abuf = buf;
                        size_t elmlen = len;
                        struct tlv e;
                        if (tlv_parse_tl(&abuf, &elmlen, &e)) {
                            memcpy(ODAI_list + ODAI_listlen, &buf[len - elmlen], elmlen);
                            ODAI_listlen += elmlen;
                        } else {
                            PrintAndLogEx(WARNING, "Error SFI[%02x]. Creating input list for Offline Data Authentication error", SFI);
                        }
                    } else {
                        memcpy(ODAI_list + ODAI_listlen, buf, len);
                        ODAI_listlen += len;
                    }
                    first_time = false;
                }

                if (decodeTLV) {
                    TLVPrintFromBuffer(buf, len);
                    PrintAndLogEx(NORMAL, "");
                }

                json_t *jsonelm = json_object();
                if (!jsonelm || json_array_append_new(sfijson, jsonelm)) {
                    res = PM3_EMALLOC;
                    goto out;
                }
                if (JsonSaveHex(jsonelm, "SFI", SFI, 1) || JsonSaveHex(jsonelm, "RecordNum", n, 1) ||
                        JsonSaveHex(jsonelm, "Offline", SFIoffline, 1)) {
                    res = PM3_EFILE;
                    goto out;
                }
                res = emv_scan_save_response(root, jsonelm, "$.Data", buf, len, extractTLVElements);
                if (res != PM3_SUCCESS) {
                    PrintAndLogEx(ERR, "Cannot save SFI %u record %d", SFI, n);
                    goto out;
                }
            }
        }
        break;
    }

    // copy Input list for Offline Data Authentication
    if (ODAI_listlen) {
        struct tlvdb *oda = tlvdb_fixed(0x21, ODAI_listlen, ODAI_list); // not a standard tag
        tlvdb_add(tlvRoot, oda);
        PrintAndLogEx(INFO, "Input list for Offline Data Authentication added to TLV [%zu bytes]", ODAI_listlen);
    }

    // getting certificates
    if (tlvdb_get(tlvRoot, 0x90, NULL)) {
        PrintAndLogEx(INFO, "Recovering certificates");
        PKISetStrictExecution(false);
        RecoveryCertificates(tlvRoot, root);
        PKISetStrictExecution(true);
    }

out:
    // free tlv object
    tlvdb_free(tlvRoot);
    EMVFreeApplications(apps);
    DropFieldEx(channel);
    SetAPDULogging(old_logging);
    if (res != PM3_SUCCESS) {
        json_decref(root);
        return res;
    }

    if (MergeJSON == false) {
        // create unique new name
        char *fname = newfilenamemcopy((char *)filename, ".json");
        if (fname == NULL) {
            json_decref(root);
            return PM3_EMALLOC;
        }
        strcpy((char *)filename, fname);
        free(fname);
    }

    res = json_dump_file(root, (char *)filename, JSON_INDENT(2));
    if (res) {
        json_decref(root);
        PrintAndLogEx(ERR, "Can't save the file: %s", filename);
        return PM3_EFILE;
    }

    PrintAndLogEx(SUCCESS, "File " _YELLOW_("`%s`") " saved.", filename);

    // free json object
    json_decref(root);
    return PM3_SUCCESS;
}

static int CmdEMVList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "emv", "7816");
}

static int emv_test_tlv(void) {
    static const uint8_t fields[] = {0xdf, 0x81, 0x01, 1, 7, 0x50, 1, 'A'};
    struct tlvdb *db = tlvdb_parse_multi(fields, sizeof(fields));
    if (!db)
        return PM3_EWRONGANSWER;

    size_t len = 0;
    const struct tlv *tag = tlvdb_get_tlv(db);
    unsigned char *encoded = tlv_encode(tag, &len);
    bool valid = tag->tag == 0xdf8101 && encoded && len == 5 && !memcmp(encoded, fields, len);
    free(encoded);

    static const uint8_t replacement[] = {1, 2};
    tlvdb_change_or_add_node(db, 0xdf8101, sizeof(replacement), replacement);
    const struct tlv *label = tlvdb_get(db, 0x50, NULL);
    valid = valid && tag->len == sizeof(replacement) && !memcmp(tag->value, replacement, tag->len) &&
            label && label->len == 1 && label->value[0] == 'A';
    tlvdb_free(db);

    static const uint8_t padded[] = {0x70, 7, 0x50, 1, 'A', 0, 0x51, 1, 'B'};
    db = tlvdb_parse_emv(padded, sizeof(padded));
    const struct tlv *second = tlvdb_get(db, 0x51, NULL);
    valid = valid && second && second->len == 1 && second->value[0] == 'B';
    tlvdb_free(db);
    db = tlvdb_parse(padded, sizeof(padded));
    valid = valid && !db;
    tlvdb_free(db);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV tag encoding and replacement %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_response_status(void) {
    bool valid = EMVResponseStatus(PM3_SUCCESS, ISO7816_OK) == PM3_SUCCESS &&
                 EMVResponseStatus(PM3_SUCCESS, 0) == PM3_EWRONGANSWER &&
                 EMVResponseStatus(ISO7816_ERR_STATUS, 0) == PM3_EWRONGANSWER &&
                 EMVResponseStatus(PM3_SUCCESS, 0x6a83) == PM3_EAPDU_FAIL &&
                 EMVResponseStatus(ISO7816_ERR_STATUS, 0x6a83) == PM3_EAPDU_FAIL &&
                 EMVResponseStatus(ISO7816_ERR_SHORT_REPLY, 0) == ISO7816_ERR_SHORT_REPLY &&
                 EMVResponseStatus(PM3_ETIMEOUT, 0) == PM3_ETIMEOUT &&
                 EMVResponseStatus(PM3_EOPABORTED, 0x6a83) == PM3_EOPABORTED &&
                 // Retry a missing reply once, but never retry a rejected SELECT.
                 EMVRetryProbe(ISO7816_ERR_SHORT_REPLY, 0) && !EMVRetryProbe(ISO7816_ERR_SHORT_REPLY, 1) &&
                 EMVRetryProbe(PM3_ECARDEXCHANGE, 0) && !EMVRetryProbe(PM3_ECARDEXCHANGE, 1) &&
                 EMVRetryProbe(PM3_ETIMEOUT, 0) && !EMVRetryProbe(PM3_ETIMEOUT, 1) &&
                 !EMVRetryProbe(PM3_EAPDU_FAIL, 0) && !EMVRetryProbe(PM3_SUCCESS, 0);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV response status with and without tracing %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_scan(void) {
    emv_application_t second = {
        .aid = {0xf0, 0, 0, 0, 2}, .aid_len = 5, .priority = 1, .has_priority = true,
        .from_ppse = true, .has_kernel_id = true, .kernel_id = {3}, .kernel_id_len = 1
    };
    emv_application_t first = {
        .next = &second, .aid = {0xf0, 0, 0, 0, 1}, .aid_len = 5, .priority = 2, .has_priority = true,
        .from_ppse = true, .has_kernel_id = true, .kernel_id = {2}, .kernel_id_len = 1
    };
    json_t *root = json_object();
    if (!root)
        return PM3_EMALLOC;
    const emv_application_t *app = EMVChooseApplication(CC_CONTACTLESS, &first);
    bool valid = app == &second && emv_scan_save_application(root, app) == PM3_SUCCESS;
    const char *aid = json_string_value(json_path_get(root, "$.Application.AID"));
    const char *kernel = json_string_value(json_path_get(root, "$.Application.KernelID"));
    valid = valid && aid && !strcmp(aid, "F0 00 00 00 02") && kernel && !strcmp(kernel, "03");
    first.next = NULL;
    second.next = &first;
    valid = valid && EMVChooseApplication(CC_CONTACTLESS, &second) == &second;
    second.has_kernel_id = false;
    second.kernel_id_len = 0;
    valid = valid && emv_scan_save_application(root, &second) == PM3_SUCCESS &&
            !json_path_get(root, "$.Application.KernelID");

    static const uint8_t padded[] = {0x70, 7, 0x50, 1, 'A', 0, 0x51, 1, 'B'};
    static const uint8_t plain[] = {0x70, 6, 0x50, 1, 'A', 0x51, 1, 'B'};
    uint8_t output = g_printAndLog;
    g_printAndLog = 0;
    for (int mode = 0; mode < 2; mode++) {
        json_t *record = json_object();
        bool ok1 = emv_scan_save_response(root, record, "$.Data", padded, sizeof(padded), mode) == PM3_SUCCESS;
        json_t *data = json_object_get(record, "Data");
        json_t *childs = data ? json_object_get(data, "Childs") : NULL;
        // json_equal does not take ownership, so the temporaries need releasing.
        json_t *exp0 = json_pack("{s:s}", "appdata", "ApplicationLabel");
        json_t *exp1 = json_pack("{s:s, s:s, s:s, s:s}", "name", "File reference data element",
                                 "tag", "51", "length", "01", "value", "42");
        json_t *expv = json_string("50 01 41 00 51 01 42");
        bool ok2 = mode ? (json_is_array(childs) && json_array_size(childs) == 2 &&
                           json_equal(json_array_get(childs, 0), exp0) &&
                           json_equal(json_array_get(childs, 1), exp1)) :
                   (json_is_object(data) &&
                    json_equal(json_object_get(data, "value"), expv));
        json_decref(exp0);
        json_decref(exp1);
        json_decref(expv);
        json_t *plainrecord = json_object();
        bool ok3 = emv_scan_save_response(root, plainrecord, "$.Data", plain, sizeof(plain), mode) == PM3_SUCCESS;
        bool ok4 = json_is_object(json_object_get(plainrecord, "Data"));
        valid = valid && record && ok1 && ok2 && ok3 && ok4;
        json_decref(record);
        json_decref(plainrecord);
        json_t *invalid = json_pack("{s:i}", "Data", 0);
        valid = valid && invalid && emv_scan_save_response(root, invalid, "$.Data", plain, sizeof(plain), mode) == PM3_EFILE;
        json_decref(invalid);
    }
    g_printAndLog = output;
    json_decref(root);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV scan response checks %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_responses(void) {
    static const uint8_t format1[] = {0x80, 6, 0, 0, 8, 1, 2, 1};
    static const uint8_t format2[] = {0x77, 10, 0x82, 2, 0, 0, 0x94, 4, 8, 1, 2, 1};
    static const uint8_t no_afl[] = {0x80, 2, 0, 0};
    static const uint8_t reversed[] = {0x80, 6, 0, 0, 8, 2, 1, 0};
    static const uint8_t duplicate[] = {0x77, 8, 0x82, 2, 0, 0, 0x82, 2, 0, 0};
    static const uint8_t empty[] = {0x70, 0};
    static const uint8_t opaque[] = {0x01};
    struct tlvdb *db = NULL;
    bool valid = EMVDecodeGPO(CC_CONTACT, format1, sizeof(format1), &db) == PM3_SUCCESS;
    size_t offset = 0;
    emv_afl_entry_t entry;
    const struct tlv *afl = EMVGPOField(db, 0x94);
    valid = valid && EMVAflNext(afl, &offset, &entry) && entry.sfi == 1 && entry.first_record == 1 &&
            entry.last_record == 2 && entry.oda_records == 1 && !EMVAflNext(afl, &offset, &entry);
    tlvdb_free(db);
    valid &= EMVDecodeGPO(CC_CONTACTLESS, format2, sizeof(format2), &db) == PM3_SUCCESS;
    valid = valid && EMVCheckGPOContext(db, EMV_CONTEXT_KERNEL_2);
    tlvdb_free(db);

    uint8_t output = g_printAndLog;
    g_printAndLog = 0;
    valid &= EMVDecodeGPO(CC_CONTACTLESS, no_afl, sizeof(no_afl), &db) == PM3_SUCCESS;
    valid = valid && EMVCheckGPOContext(db, EMV_CONTEXT_KERNEL_3) && !EMVCheckGPOContext(db, EMV_CONTEXT_KERNEL_2);
    tlvdb_free(db);
    valid &= EMVDecodeGPO(CC_CONTACT, no_afl, sizeof(no_afl), &db) == PM3_EWRONGANSWER;
    tlvdb_free(db);
    valid &= EMVDecodeGPO(CC_CONTACTLESS, reversed, sizeof(reversed), &db) == PM3_EWRONGANSWER;
    tlvdb_free(db);
    valid &= EMVDecodeGPO(CC_CONTACTLESS, duplicate, sizeof(duplicate), &db) == PM3_EWRONGANSWER;
    tlvdb_free(db);
    g_printAndLog = output;

    valid &= EMVDecodeApplicationRecord(1, empty, sizeof(empty), &db) == PM3_EWRONGANSWER;
    tlvdb_free(db);
    valid &= EMVDecodeApplicationRecord(11, opaque, 0, &db) == PM3_EWRONGANSWER;
    valid &= EMVDecodeApplicationRecord(11, opaque, sizeof(opaque), &db) == PM3_SUCCESS && !db;
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV GPO and record validation %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_dol(void) {
    // A 128-byte field must not consume the next tag as a BER length.
    static const uint8_t fields[] = {0x9f, 0x4e, 0x80, 0x9f, 0x02, 3, 0x5a, 4};
    static const uint8_t amount[] = {0, 0, 0, 0, 1, 0};
    static const uint8_t digits[] = {0x12, 0x3f};
    static const uint8_t expected[] = {0, 1, 0, 0x12, 0x3f, 0xff, 0xff};
    const struct tlv dol = {EMV_PDOL, sizeof(fields), fields};
    struct tlvdb *values = tlvdb_fixed(0x9f02, sizeof(amount), amount);
    if (!values)
        return PM3_EMALLOC;
    tlvdb_change_or_add_node(values, 0x5a, sizeof(digits), digits);

    struct tlv *data = dol_process(&dol, values, 0x83);
    tlvdb_free(values);
    bool valid = data && data->len == 128 + sizeof(expected) &&
                 !memcmp(data->value + 128, expected, sizeof(expected));
    free(data);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV DOL lengths and padding %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_decode_log_format(int result, uint16_t sw, const uint8_t *data, size_t len,
                                 struct tlvdb **response, size_t *length) {
    *response = NULL;
    *length = 0;
    result = EMVResponseStatus(result, sw);
    if (result == PM3_EAPDU_FAIL && !sw)
        return PM3_ECARDEXCHANGE;
    if (result != PM3_SUCCESS)
        return result;

    struct tlvdb *db = tlvdb_parse_emv(data, len);
    const struct tlv *format = tlvdb_get_tlv(db);
    if (!format || format->tag != 0x9f4f || !dol_get_length(format, length) || !*length) {
        tlvdb_free(db);
        return PM3_EWRONGANSWER;
    }
    *response = db;
    return PM3_SUCCESS;
}

static int emv_test_log_format(void) {
    static const uint8_t reply[] = {0x9f, 0x4f, 5, 0x9a, 3, 0x5f, 0x2a, 2};
    static const uint8_t truncated[] = {0x9f, 0x4f, 4, 0x9a, 3, 0x5f, 0x2a};
    struct tlvdb *format;
    size_t length;
    int res = emv_decode_log_format(PM3_SUCCESS, ISO7816_OK, reply, sizeof(reply), &format, &length);
    bool valid = res == PM3_SUCCESS && length == 5;
    tlvdb_free(format);

    res = emv_decode_log_format(PM3_SUCCESS, ISO7816_OK, truncated, sizeof(truncated), &format, &length);
    valid &= res == PM3_EWRONGANSWER && !format;
    tlvdb_free(format);

    // The ISO7816 layer returns 5 on a rejected GET DATA when APDU logging is enabled.
    valid &= emv_decode_log_format(PM3_SUCCESS, 0, reply, sizeof(reply), &format, &length) == PM3_EWRONGANSWER;
    valid &= emv_decode_log_format(ISO7816_ERR_STATUS, 0, reply, sizeof(reply), &format, &length) == PM3_EWRONGANSWER;
    valid &= emv_decode_log_format(PM3_SUCCESS, 0x6a88, NULL, 0, &format, &length) == PM3_EAPDU_FAIL;
    valid &= emv_decode_log_format(ISO7816_ERR_STATUS, 0x6a88, NULL, 0, &format, &length) == PM3_EAPDU_FAIL;
    valid &= emv_decode_log_format(PM3_EAPDU_FAIL, 0, NULL, 0, &format, &length) == PM3_ECARDEXCHANGE;
    valid &= emv_decode_log_format(PM3_EOPABORTED, 0, NULL, 0, &format, &length) == PM3_EOPABORTED;
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV log format status and length %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_log_record(void) {
    uint8_t reply[] = {0x9f, 0x4f, 5, 0x9a, 3, 0x9f, 0x02, 6};
    static const uint8_t data[] = {0x26, 0x01, 0x02, 0, 0, 0, 0, 5, 0};
    struct tlvdb *db = tlvdb_parse_emv(reply, sizeof(reply));
    const struct tlv *format = tlvdb_get_tlv(db);
    memset(reply, 0, sizeof(reply));
    struct tlvdb *record = dol_parse_ex(format, data, sizeof(data), false);
    const struct tlv *amount = tlvdb_get(record, 0x9f02, NULL);
    bool valid = amount && amount->len == 6 && !memcmp(amount->value, data + 3, 6);
    tlvdb_free(record);

    record = dol_parse_ex(format, data, sizeof(data) - 1, false);
    tlvdb_free(db);
    valid = valid && !record;
    tlvdb_free(record);

    static const uint8_t variable_fields[] = {0x9a, 3, 0x50, 0};
    static const uint8_t sample[] = {0x24, 0x02, 0x29, 'A', 'B'};
    const struct tlv variable = {0x9f4f, sizeof(variable_fields), variable_fields};
    for (int exact = 0; exact <= 1; exact++) {
        record = dol_parse_ex(&variable, sample, sizeof(sample), exact);
        const struct tlv *last = tlvdb_get(record, 0x50, NULL);
        valid = valid && last && last->len == 2 && !memcmp(last->value, "AB", 2);
        tlvdb_free(record);

        record = dol_parse_ex(&variable, sample, 2, exact);
        valid = valid && !record;
        tlvdb_free(record);
    }
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV transaction log record %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_ppse_padding(void) {
    static const uint8_t response[] = {
        0x6f, 0x0f, 0x00, 0xa5, 0x0c, 0xbf, 0x0c, 0x09,
        0x61, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x00, 0x03
    };
    struct tlvdb *directory = tlvdb_parse_emv(response, sizeof(response));
    const struct tlv *aid = tlvdb_get(directory, 0x4f, NULL);
    bool valid = EMVDirectoryMatches(directory, 2) && aid && aid->len == 5 &&
                 !memcmp(aid->value, response + sizeof(response) - 5, 5);
    tlvdb_free(directory);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV PPSE padding %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_application_priority(void) {
    emv_application_t second = {.priority = 1, .has_priority = true};
    emv_application_t first = {.next = &second, .priority = 2, .has_priority = true};
    bool valid = EMVChooseApplication(CC_CONTACTLESS, &first) == &second;

    // Equal ranks keep directory order, including unranked contactless entries.
    first.priority = 1;
    valid = valid && EMVChooseApplication(CC_CONTACTLESS, &first) == &first;
    first.priority = 0;
    second.priority = 15;
    valid = valid && EMVChooseApplication(CC_CONTACTLESS, &first) == &first;

    first.priority = 0x81;
    second.priority = 2;
    valid = valid && EMVChooseApplication(CC_CONTACTLESS, &first) == &first &&
            EMVChooseApplication(CC_CONTACT, &first) == &second;
    first.next = NULL;
    valid = valid && !EMVChooseApplication(CC_CONTACT, &first);

    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV application priority %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static bool emv_pdol_requests_ttq(const struct tlv *pdol) {
    if (!pdol)
        return false;

    const uint8_t *data = pdol->value;
    size_t left = pdol->len;
    struct tlv entry;
    while (left && dol_read_entry(&data, &left, &entry)) {
        // Book C-3, Annex A: Terminal Transaction Qualifiers (9F66).
        if (entry.tag == 0x9f66 && entry.len)
            return true;
    }
    return false;
}

typedef struct {
    const TransactionType_t *modes;
    size_t count;
    bool select_next_on_6985;
} emv_gpo_profiles_t;

static emv_gpo_profiles_t emv_reader_gpo_profiles(const emv_application_t *app, emv_context_t context,
                                                  bool explicit_aid, const struct tlv *pdol) {
    static const TransactionType_t legacy[] = {TT_MSD, TT_VSDC, TT_QVSDCMCHIP};
    static const TransactionType_t visa[] = {TT_QVSDCMCHIP, TT_MSD, TT_VSDC};
    // Without TTQ, changing the profile would send the same GPO again.
    bool has_ttq = context != EMV_CONTEXT_CONTACT && emv_pdol_requests_ttq(pdol);
    if (context == EMV_CONTEXT_KERNEL_3 && GetCardPSVendor(app->aid, app->aid_len) == CV_VISA) {
        return (emv_gpo_profiles_t) {
            .modes = visa,
            .count = explicit_aid && has_ttq ? ARRAYLEN(visa) : 1,
            .select_next_on_6985 = !explicit_aid,
        };
    }
    return (emv_gpo_profiles_t) {.modes = legacy, .count = has_ttq ? ARRAYLEN(legacy) : 1};
}

static int emv_reader_build_gpo_data(const struct tlv *pdol, TransactionType_t mode, uint8_t **encoded, size_t *len) {
    *encoded = NULL;
    *len = 0;
    size_t data_len;
    // A short GPO APDU must also fit the tag 83 header (up to three bytes).
    if (!dol_get_length(pdol, &data_len) || data_len > UINT8_MAX - 3)
        return PM3_EWRONGANSWER;

    // Book 3 v4.4, section 5.4: fill the card's list from terminal values.
    struct tlvdb *terminal = NULL;
    if (data_len) {
        terminal = tlvdb_fixed(1, 0, NULL);
        if (!terminal)
            return PM3_EMALLOC;
        int res = InitTransactionParameters(terminal, false, mode, false);
        if (res != PM3_SUCCESS) {
            tlvdb_free(terminal);
            return res;
        }
    }
    struct tlv *value = dol_process(pdol, terminal, 0x83);
    tlvdb_free(terminal);
    if (!value)
        return PM3_EMALLOC;

    *encoded = tlv_encode(value, len);
    free(value);
    return *encoded ? PM3_SUCCESS : PM3_EMALLOC;
}

static bool emv_reader_take_application(Iso7816CommandChannel channel, emv_application_t **apps, emv_application_t *selected) {
    const emv_application_t *app = EMVChooseApplication(channel, *apps);
    if (!app)
        return false;

    emv_application_t **link = apps;
    while (*link != app)
        link = &(*link)->next;
    emv_application_t *node = *link;
    *link = node->next;
    *selected = *node;
    selected->next = NULL;
    free(node);
    return true;
}

static bool emv_same_aid(const emv_application_t *a, const emv_application_t *b) {
    return a->aid_len == b->aid_len && !memcmp(a->aid, b->aid, a->aid_len);
}

// A reply too short to carry a status word says nothing about the outcome,
// so it earns the same single retry as a lost exchange.
static bool emv_reader_retry_directory(int res, int attempt) {
    return EMVRetryProbe(res, attempt);
}

static const char *emv_generic_kernel(const emv_application_t *app, char *text, size_t size) {
    if (!app->from_ppse || !app->has_kernel_id || !app->kernel_id_len ||
            (app->kernel_id_len == 1 && !app->kernel_id[0]))
        return "Contactless kernel unknown for this application";
    if (app->kernel_id_len == 1 && app->kernel_id[0] < 0x40)
        snprintf(text, size, "Kernel %u (generic decoding)", app->kernel_id[0]);
    else
        snprintf(text, size, "Kernel ID %s (generic decoding)", sprint_hex_inrow(app->kernel_id, app->kernel_id_len));
    return text;
}

static void emv_reader_match_aid(emv_application_t *requested, const emv_application_t *apps) {
    const emv_application_t *match = NULL;
    for (const emv_application_t *app = apps; app; app = app->next) {
        if (!emv_same_aid(app, requested))
            continue;
        // An AID alone cannot distinguish two different kernels.
        if (match) {
            emv_context_t context = EMVApplicationContext(CC_CONTACTLESS, app);
            if (context != EMVApplicationContext(CC_CONTACTLESS, match))
                return;
            if (context == EMV_CONTEXT_UNKNOWN && (app->kernel_id_len != match->kernel_id_len ||
                                                   memcmp(app->kernel_id, match->kernel_id, app->kernel_id_len)))
                return;
        }
        match = app;
    }
    if (match) {
        *requested = *match;
        requested->next = NULL;
    }
}

static bool emv_reader_try_next_application(emv_application_t **apps, const emv_application_t *selected,
                                            emv_gpo_profiles_t profiles, int res, uint16_t sw) {
    // Book C-3, section 5.2.2.2: resume application selection on 6985.
    if (!profiles.select_next_on_6985 || res != PM3_EAPDU_FAIL || sw != 0x6985)
        return false;

    // Discard only duplicates of the rejected AID/kernel pair.
    emv_application_t **link = apps;
    while (*link) {
        emv_application_t *app = *link;
        if (emv_same_aid(app, selected) && EMVApplicationContext(CC_CONTACTLESS, app) == EMV_CONTEXT_KERNEL_3) {
            *link = app->next;
            free(app);
        } else {
            link = &app->next;
        }
    }
    return *apps != NULL;
}

static const char *emv_reader_label(const emv_application_t *app, struct tlvdb *fci_fields) {
    const struct tlv *label = tlvdb_get_tlv(tlvdb_find(fci_fields, 0x50));
    if (label && label->len && label->len < sizeof(app->label))
        return sprint_ascii(label->value, label->len);
    return app->label;
}

static int emv_test_reader_label(void) {
    static const uint8_t response[] = {
        0x6f, 0x11, 0x84, 0x07, 0xa0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10,
        0xa5, 0x06, 0x50, 0x04, 'V', 'I', 'S', 'A'
    };
    const emv_application_t automatic = {.label = "DEBIT"};
    const emv_application_t direct = {0};
    struct tlvdb *fci = tlvdb_parse_emv(response, sizeof(response));
    struct tlvdb *fields = EMVApplicationFCIFields(fci);
    bool valid = !strcmp(emv_reader_label(&automatic, fields), "VISA") &&
                 !strcmp(emv_reader_label(&direct, fields), "VISA") &&
                 !strcmp(emv_reader_label(&automatic, NULL), "DEBIT") &&
                 emv_reader_label(&direct, NULL)[0] == '\0';
    tlvdb_free(fci);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV reader label %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_pan_padding(void) {
    bool valid = emv_pan_length("000000000000001F") == 15 &&
                 emv_pan_length("0000000000000010") == 16 &&
                 emv_pan_length("0000000000000000001F") == 19 &&
                 emv_pan_length("00000000000000000010") == 0 &&
                 emv_pan_length("12F3") == 0 &&
                 emv_pan_length("123A") == 0;
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV PAN padding %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_reader_application_retry(void) {
    static const emv_application_t candidates[] = {
        {.aid = {0xa0, 0, 0, 0, 4, 0x10, 0x10}, .aid_len = 7, .priority = 2, .from_ppse = true},
        {.aid = {0xa0, 0, 0, 0, 3, 0x10, 0x10}, .aid_len = 7, .priority = 1, .from_ppse = true},
        {
            .aid = {0xa0, 0, 0, 0, 3, 0x10, 0x10}, .aid_len = 7, .priority = 3, .from_ppse = true,
            .has_kernel_id = true, .kernel_id = {3}, .kernel_id_len = 1
        },
        {
            .aid = {0xa0, 0, 0, 0, 3, 0x10, 0x10}, .aid_len = 7, .priority = 4, .from_ppse = true,
            .has_kernel_id = true, .kernel_id = {2}, .kernel_id_len = 1
        },
    };
    emv_application_t *apps = NULL;
    emv_application_t **tail = &apps;
    for (size_t i = 0; i < ARRAYLEN(candidates); i++) {
        emv_application_t *node = malloc(sizeof(*node));
        if (!node) {
            EMVFreeApplications(apps);
            return PM3_EMALLOC;
        }
        *node = candidates[i];
        *tail = node;
        tail = &node->next;
    }

    emv_application_t generic = {.from_ppse = true, .has_kernel_id = true, .kernel_id = {4}, .kernel_id_len = 1};
    char kernel[64];
    bool valid = EMVApplicationContext(CC_CONTACTLESS, &generic) == EMV_CONTEXT_UNKNOWN &&
                 !strcmp(emv_generic_kernel(&generic, kernel, sizeof(kernel)), "Kernel 4 (generic decoding)") &&
                 emv_reader_retry_directory(ISO7816_ERR_SHORT_REPLY, 0) &&
                 !emv_reader_retry_directory(ISO7816_ERR_SHORT_REPLY, 1) && !emv_reader_retry_directory(PM3_EOPABORTED, 0) &&
                 emv_reader_retry_directory(PM3_ECARDEXCHANGE, 0) && !emv_reader_retry_directory(PM3_ECARDEXCHANGE, 1) &&
                 emv_reader_retry_directory(PM3_ETIMEOUT, 0) && !emv_reader_retry_directory(PM3_ETIMEOUT, 1) &&
                 !emv_reader_retry_directory(PM3_EAPDU_FAIL, 0) && !emv_reader_retry_directory(PM3_SUCCESS, 0);
    emv_application_t selected;
    valid = valid && emv_reader_take_application(CC_CONTACTLESS, &apps, &selected) && selected.priority == 1;
    if (valid) {
        emv_application_t requested = {.aid = {0xa0, 0, 0, 0, 3, 0x10, 0x10}, .aid_len = 7};
        emv_reader_match_aid(&requested, apps);
        emv_context_t context = EMVApplicationContext(CC_CONTACTLESS, &selected);
        emv_gpo_profiles_t automatic = emv_reader_gpo_profiles(&selected, context, false, NULL);
        emv_gpo_profiles_t direct = emv_reader_gpo_profiles(&selected, context, true, NULL);
        valid = EMVApplicationContext(CC_CONTACTLESS, &requested) == EMV_CONTEXT_UNKNOWN &&
                !emv_reader_try_next_application(&apps, &selected, direct, PM3_EAPDU_FAIL, 0x6985) &&
                !emv_reader_try_next_application(&apps, &selected, automatic, PM3_EAPDU_FAIL, 0) &&
                !emv_reader_try_next_application(&apps, &selected, automatic, PM3_EAPDU_FAIL, 0x6986) &&
                !emv_reader_try_next_application(&apps, &selected, automatic, PM3_EWRONGANSWER, 0x6985);

        valid = valid && emv_reader_try_next_application(&apps, &selected, automatic, PM3_EAPDU_FAIL, 0x6985) &&
                emv_reader_take_application(CC_CONTACTLESS, &apps, &selected) && selected.priority == 2 &&
                emv_reader_take_application(CC_CONTACTLESS, &apps, &selected) && selected.priority == 4 && !apps;
    }
    EMVFreeApplications(apps);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV reader application retry %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_reader_gpo_data(void) {
    const emv_application_t visa = {.aid = {0xa0, 0, 0, 0, 3, 0x10, 0x10}, .aid_len = 7, .from_ppse = true};
    const emv_application_t mastercard = {.aid = {0xa0, 0, 0, 0, 4, 0x10, 0x10}, .aid_len = 7, .from_ppse = true};
    const emv_application_t requested = {.aid = {0xa0, 0, 0, 0, 3, 0x10, 0x10}, .aid_len = 7};
    emv_application_t direct = requested;
    emv_reader_match_aid(&direct, &visa);
    static const uint8_t fields[] = {0x9f, 0x02, 2, 0x9f, 0x66, 4};
    const struct tlv pdol = {EMV_PDOL, sizeof(fields), fields};
    const struct {
        const emv_application_t *app;
        Iso7816CommandChannel channel;
        bool explicit_aid;
        size_t count;
        uint8_t ttq[3];
    } cases[] = {
        {&visa, CC_CONTACTLESS, false, 1, {0x26}},
        {&direct, CC_CONTACTLESS, true, 3, {0x26, 0x86, 0x46}},
        {&requested, CC_CONTACTLESS, true, 3, {0x86, 0x46, 0x26}},
        {&mastercard, CC_CONTACTLESS, false, 3, {0x86, 0x46, 0x26}},
        {&requested, CC_CONTACT, true, 1, {0x86}},
    };
    bool valid = true;
    for (size_t i = 0; valid && i < ARRAYLEN(cases); i++) {
        emv_context_t context = EMVApplicationContext(cases[i].channel, cases[i].app);
        emv_gpo_profiles_t profiles = emv_reader_gpo_profiles(cases[i].app, context, cases[i].explicit_aid, &pdol);
        valid = profiles.count == cases[i].count &&
                emv_reader_gpo_profiles(cases[i].app, context, cases[i].explicit_aid, NULL).count == 1;
        for (size_t j = 0; valid && j < profiles.count; j++) {
            const uint8_t expected[] = {0x83, 0x06, 0x01, 0x00, cases[i].ttq[j], 0, 0, 0};
            uint8_t *encoded = NULL;
            size_t len = 0;
            valid = emv_reader_build_gpo_data(&pdol, profiles.modes[j], &encoded, &len) == PM3_SUCCESS &&
                    len == sizeof(expected) && !memcmp(encoded, expected, len);
            free(encoded);
        }
    }

    uint8_t large_field[] = {0x9f, 0x37, 252};
    const struct tlv large_pdol = {EMV_PDOL, sizeof(large_field), large_field};
    uint8_t *encoded = NULL;
    size_t len = 0;
    valid = valid && emv_reader_build_gpo_data(&large_pdol, TT_MSD, &encoded, &len) == PM3_SUCCESS &&
            len == UINT8_MAX && !memcmp(encoded, (uint8_t[]) {0x83, 0x81, 0xfc}, 3);
    free(encoded);
    large_field[2]++;
    encoded = NULL;
    valid = valid && emv_reader_build_gpo_data(&large_pdol, TT_MSD, &encoded, &len) == PM3_EWRONGANSWER;
    free(encoded);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV reader GPO data %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_test_track_fields(void) {
    emv_track_fields_t fields;
    bool valid = emv_decode_track("123456789012345D281220101F", false, &fields) &&
                 fields.pan_len == 15 && !strncmp(fields.expiry, "2812201", 7) && fields.discretionary_len == 2 &&
                 emv_decode_track("B1234567890123456789^TEST/NAME^3012101ABC", true, &fields) &&
                 fields.pan_len == 19 && fields.name_len == 9 && !strncmp(fields.name, "TEST/NAME", 9) &&
                 !strncmp(fields.expiry, "3012101", 7) && fields.discretionary_len == 3 &&
                 !emv_decode_track("123456789012345D2812", false, &fields) &&
                 !emv_decode_track("B123456789012345^NAME", true, &fields);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV track fields %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int CmdEMVTest(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv test",
                  "Executes tests\n",
                  "emv test -i\n"
                  "emv test --long"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0("i", "ignore", "Ignore timing tests for VM"),
        arg_lit0("l", "long",   "Run long tests too"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool ignoreTimeTest = arg_get_lit(ctx, 1);
    bool runSlowTests = arg_get_lit(ctx, 2);
    CLIParserFree(ctx);

    int res = emv_test_tlv();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_response_status();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_scan();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_responses();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_dol();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_log_format();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_log_record();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_ppse_padding();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_application_priority();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_reader_label();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_pan_padding();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_track_fields();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_reader_gpo_data();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_reader_application_retry();
    if (res != PM3_SUCCESS)
        return res;
    res = emv_test_reader_details();
    if (res != PM3_SUCCESS)
        return res;
    return ExecuteCryptoTests(true, ignoreTimeTest, runSlowTests);
}

static int CmdEMVRoca(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv roca",
                  "Tries to extract public keys and run the ROCA test against them.\n",
                  "emv roca -w  -> select --CONTACT-- card and run test\n"
                  "emv roca     -> select --CONTACTLESS-- card and run test\n"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_lit0(NULL, "test",   "Perform self tests"),
        arg_lit0("a",  "apdu",     "Show APDU requests and responses"),
        arg_lit0("w",  "wired",    "Send data via contact (iso7816) interface. (def: Contactless interface)"),
        arg_lit0(NULL, "t0", "use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "use protocol T=1 on the contact interface"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    if (arg_get_lit(ctx, 1)) {
        CLIParserFree(ctx);
        return roca_self_test();
    }

    bool show_apdu = arg_get_lit(ctx, 2);

    Iso7816CommandChannel channel = CC_CONTACTLESS;
    if (arg_get_lit(ctx, 3))
        channel = CC_CONTACT;

    bool use_t0 = arg_get_lit(ctx, 4);
    bool use_t1 = arg_get_lit(ctx, 5);
    CLIParserFree(ctx);

    if (emv_set_protocol(use_t0, use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }
    Iso7816PrintChannel(channel);

    if (IfPm3Smartcard() == false) {
        if (channel == CC_CONTACT) {
            PrintAndLogEx(WARNING, "PM3 does not have SMARTCARD support, exiting");
            return PM3_EDEVNOTSUPP;
        }
    }

    // select card
    uint8_t psenum = (channel == CC_CONTACT) ? 1 : 2;

    SetAPDULogging(show_apdu);

    uint8_t AID[APDU_AID_LEN] = {0};
    size_t AIDlen = 0;
    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    uint16_t sw = 0;
    uint8_t ODAI_list[4096];
    size_t ODAI_listlen = 0;
    int res;

    emv_application_t *apps = NULL;

    // EMV PPSE
    PrintAndLogEx(INFO, "PPSE");
    res = EMVSearchPSE(channel, false, true, psenum, false, &apps, false, NULL);

    // check PPSE and select application id
    if (!res) {
        EMVPrintApplications(apps);
    } else {
        // EMV SEARCH with AID list
        PrintAndLogEx(INFO, "starting AID search");
        if (EMVSearch(channel, false, true, false, &apps, false)) {
            PrintAndLogEx(ERR, "Can't found any of EMV AID, exiting");
            EMVFreeApplications(apps);
            DropFieldEx(channel);
            SetAPDULogging(false);
            return PM3_ERFTRANS;
        }

        // check search and select application id
        EMVPrintApplications(apps);
    }

    // EMV SELECT application
    SetAPDULogging(false);
    EMVSelectApplication(channel, apps, AID, &AIDlen);

    EMVFreeApplications(apps);

    if (!AIDlen) {
        PrintAndLogEx(INFO, "Can't select AID or EMV AID not found, exiting");
        DropFieldEx(channel);
        return PM3_ERFTRANS;
    }

    // Init TLV tree
    const char *alr = "Root terminal TLV tree";
    struct tlvdb *tlvRoot = tlvdb_fixed(1, strlen(alr), (const unsigned char *)alr);

    // EMV SELECT applet
    PrintAndLogEx(INFO, "Selecting AID: " _YELLOW_("%s"), sprint_hex_inrow(AID, AIDlen));
    res = EMVSelect(channel, false, true, AID, AIDlen, buf, sizeof(buf), &len, &sw, tlvRoot);

    if (res) {
        PrintAndLogEx(ERR, "Can't select AID (%d), exiting", res);
        tlvdb_free(tlvRoot);
        DropFieldEx(channel);
        return PM3_ERFTRANS;
    }

    PrintAndLogEx(INFO, "Init transaction parameters");
    res = InitTransactionParameters(tlvRoot, true, TT_QVSDCMCHIP, false);
    if (res != PM3_SUCCESS) {
        tlvdb_free(tlvRoot);
        DropFieldEx(channel);
        return res;
    }

    PrintAndLogEx(INFO, "Calc PDOL");
    struct tlv *pdol_data_tlv = dol_process(tlvdb_get(tlvRoot, 0x9f38, NULL), tlvRoot, 0x83);
    if (!pdol_data_tlv) {
        PrintAndLogEx(ERR, "Can't create PDOL TLV");
        tlvdb_free(tlvRoot);
        DropFieldEx(channel);
        return PM3_ESOFT;
    }

    size_t pdol_data_tlv_data_len;
    unsigned char *pdol_data_tlv_data = tlv_encode(pdol_data_tlv, &pdol_data_tlv_data_len);
    if (!pdol_data_tlv_data) {
        PrintAndLogEx(ERR, "Can't create PDOL data, exiting");
        tlvdb_free(tlvRoot);
        DropFieldEx(channel);
        free(pdol_data_tlv);
        return PM3_ESOFT;
    }
    PrintAndLogEx(INFO, "PDOL data[%zu]: %s", pdol_data_tlv_data_len, sprint_hex(pdol_data_tlv_data, pdol_data_tlv_data_len));

    PrintAndLogEx(INFO, "GPO");
    struct tlvdb *gpo = NULL;
    res = EMVGPO(channel, true, pdol_data_tlv_data, pdol_data_tlv_data_len, buf, sizeof(buf), &len, &sw, &gpo);

    free(pdol_data_tlv_data);
    free(pdol_data_tlv);

    if (res) {
        PrintAndLogEx(ERR, "GPO error(%d): %4x, exiting", res, sw);
        tlvdb_free(tlvRoot);
        DropFieldEx(channel);
        return PM3_ERFTRANS;
    }
    tlvdb_add(tlvRoot, gpo);

    PrintAndLogEx(INFO, "Read records from AFL");
    const struct tlv *AFL = EMVGPOField(gpo, 0x94);

    while (AFL && AFL->len) {
        if (AFL->len % 4) {
            PrintAndLogEx(ERR, "Wrong AFL length: %zu", AFL->len);
            break;
        }

        for (int i = 0; i < AFL->len / 4; i++) {
            uint8_t SFI = AFL->value[i * 4 + 0] >> 3;
            uint8_t SFIstart = AFL->value[i * 4 + 1];
            uint8_t SFIend = AFL->value[i * 4 + 2];
            uint8_t SFIoffline = AFL->value[i * 4 + 3];

            PrintAndLogEx(INFO, "   SFI[%02x] start :%02x end :%02x  offline :%02x", SFI, SFIstart, SFIend, SFIoffline);
            if (SFI == 0 || SFI == 31 || SFIstart == 0 || SFIstart > SFIend) {
                PrintAndLogEx(ERR, "SFI ERROR, skipping");
                continue;
            }

            for (int n = SFIstart; n <= SFIend; n++) {
                PrintAndLogEx(INFO, "      SFI[%02x] %d", SFI, n);

                res = EMVReadRecord(channel, true, SFI, n, buf, sizeof(buf), &len, &sw, tlvRoot);
                if (res) {
                    PrintAndLogEx(ERR, "SFI[%02x]. APDU error %4x", SFI, sw);
                    continue;
                }

                // Build Input list for Offline Data Authentication
                // EMV 4.3 book3 10.3, page 96
                if (SFIoffline > 0) {
                    if (SFI < 11) {
                        const unsigned char *abuf = buf;
                        size_t elmlen = len;
                        struct tlv e;
                        if (tlv_parse_tl(&abuf, &elmlen, &e)) {
                            memcpy(ODAI_list + ODAI_listlen, &buf[len - elmlen], elmlen);
                            ODAI_listlen += elmlen;
                        } else {
                            PrintAndLogEx(WARNING, "Error SFI[%02x]. Creating input list for Offline Data Authentication error", SFI);
                        }
                    } else {
                        memcpy(ODAI_list + ODAI_listlen, buf, len);
                        ODAI_listlen += len;
                    }
                    SFIoffline--;
                }
            }
        }
        break;
    }

    // getting certificates
    int ret = PM3_SUCCESS;

    // copy Input list for Offline Data Authentication
    if (ODAI_listlen) {
        struct tlvdb *oda = tlvdb_fixed(0x21, ODAI_listlen, ODAI_list); // not a standard tag
        tlvdb_add(tlvRoot, oda);
        PrintAndLogEx(INFO, "Input list for Offline Data Authentication added to TLV [%zu bytes]", ODAI_listlen);
    }

    if (tlvdb_get(tlvRoot, 0x90, NULL)) {
        PrintAndLogEx(INFO, "Recovering certificates");
        PKISetStrictExecution(false);

        struct emv_pk *pk = get_ca_pk(tlvRoot);
        if (!pk) {
            PrintAndLogEx(ERR, "ERROR: Key not found, exiting");
            ret = PM3_ESOFT;
            goto out;
        }

        struct emv_pk *issuer_pk = emv_pki_recover_issuer_cert(pk, tlvRoot);
        if (!issuer_pk) {
            emv_pk_free(pk);
            PrintAndLogEx(WARNING, "WARNING: Issuer certificate not found, exiting");
            ret = PM3_ESOFT;
            goto out;
        }

        PrintAndLogEx(SUCCESS, "Issuer Public key recovered  RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                      sprint_hex(issuer_pk->rid, 5),
                      issuer_pk->index,
                      sprint_hex(issuer_pk->serial, 3)
                     );


        const struct tlv *sda_tlv = tlvdb_get(tlvRoot, 0x21, NULL);
        struct emv_pk *icc_pk = emv_pki_recover_icc_cert(issuer_pk, tlvRoot, sda_tlv);
        if (!icc_pk) {
            emv_pk_free(pk);
            emv_pk_free(issuer_pk);
            PrintAndLogEx(WARNING, "WARNING: ICC certificate not found, exiting");
            ret = PM3_ESOFT;
            goto out;
        }

        PrintAndLogEx(SUCCESS, "ICC Public key recovered     RID " _YELLOW_("%s") " IDX " _YELLOW_("%02hhx") " CSN " _YELLOW_("%s"),
                      sprint_hex(icc_pk->rid, 5),
                      icc_pk->index,
                      sprint_hex(icc_pk->serial, 3)
                     );

        PrintAndLogEx(INFO, "ICC Public key modulus:");
        print_hex_break(icc_pk->modulus, icc_pk->mlen, 16);

        // icc_pk->exp, icc_pk->elen
        // icc_pk->modulus, icc_pk->mlen
        if (icc_pk->elen > 0 && icc_pk->mlen > 0) {
            PrintAndLogEx(NORMAL, "");
            if (emv_rocacheck(icc_pk->modulus, icc_pk->mlen, false)) {
                PrintAndLogEx(SUCCESS, "ICC Public key is " _RED_("subject") " to ROCA vulnerability, it is considered insecure");
            } else {
                PrintAndLogEx(INFO, "ICC Public key is " _GREEN_("not subject") " to ROCA vulnerability, it is secure");
            }
        }

        PKISetStrictExecution(true);
    }

out:
    SetAPDULogging(false);
    tlvdb_free(tlvRoot);
    DropFieldEx(channel);
    return ret;
}

// Book 3 v4.4, Annex A: up to four two-letter ISO 639 codes.
static bool emv_print_language_preference(const struct tlv *field) {
    if (!field || !field->len)
        return true;
    if (field->len > 8 || field->len % 2)
        return false;

    char languages[sizeof("aa, aa, aa, aa")] = {0};
    size_t pos = 0;
    for (size_t i = 0; i < field->len; i++) {
        uint8_t c = field->value[i];
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
        if (c < 'a' || c > 'z')
            return false;
        if (i && i % 2 == 0) {
            languages[pos++] = ',';
            languages[pos++] = ' ';
        }
        languages[pos++] = c;
    }
    PrintAndLogEx(INFO, "Languages...... %s", languages);
    return true;
}

// PM3_ENODATA skips tags that don't appear in the detailed report.
static int emv_detail_field_status(const struct tlv *field) {
    if (!field->len)
        return PM3_ENODATA;

    bool valid;
    switch (field->tag) {
        case EMV_ISSUER_COUNTRY:
        case EMV_APPLICATION_CURRENCY:
            // n3 is packed decimal with a leading zero.
            valid = field->len == 2 && field->value[0] <= 9 &&
                    (field->value[1] >> 4) <= 9 && (field->value[1] & 0x0f) <= 9;
            break;
        case EMV_APPLICATION_EFFECTIVE:
        case EMV_APPLICATION_EXPIRY:
            valid = EMVDateValid(field);
            break;
        case EMV_APPLICATION_VERSION:
        case 0x9f36: // ATC
        case 0x9f13: // Last online ATC
            valid = field->len == 2;
            break;
        case EMV_LOWER_OFFLINE_LIMIT:
        case EMV_UPPER_OFFLINE_LIMIT:
        case 0x9f17: // PIN Try Counter
            valid = field->len == 1;
            break;
        case EMV_CARDHOLDER_NAME:
        case EMV_CARDHOLDER_NAME_EXTENDED:
        case EMV_CDOL1:
        case EMV_CDOL2:
        case 0x9f07: // Application Usage Control
        case 0x8e:   // CVM list
            return PM3_SUCCESS;
        default:
            return PM3_ENODATA;
    }
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

// The reader frees each record before reading the next.
static int emv_collect_detail_fields(struct tlvdb **details, const struct tlvdb *response, const char *source) {
    for (struct tlvdb *node = tlvdb_elm_get_children(response); node; node = tlvdb_elm_get_next(node)) {
        const struct tlv *field = tlvdb_get_tlv(node);
        int status = emv_detail_field_status(field);
        if (status == PM3_ENODATA)
            continue;
        const struct tlv *previous = tlvdb_get(*details, field->tag, NULL);
        if (status != PM3_SUCCESS || (previous && !tlv_equal(previous, field))) {
            PrintAndLogEx(FAILED, "%s: %s %s (%X)", source, status == PM3_SUCCESS ? "conflicting" : "invalid",
                          emv_get_tag_name(field), field->tag);
            return PM3_EWRONGANSWER;
        }
        if (previous)
            continue;

        struct tlvdb *copy = tlvdb_fixed(field->tag, field->len, field->value);
        if (!copy)
            return PM3_EMALLOC;
        if (*details)
            tlvdb_add(*details, copy);
        else
            *details = copy;
    }
    return PM3_SUCCESS;
}

static int emv_test_reader_details(void) {
    static const uint8_t gpo[] = {0x77, 9, 0x82, 2, 0, 0x20, 0x9f, 0x36, 2, 0, 7};
    static const uint8_t record[] = {0x70, 10, 0x5f, 0x28, 2, 0x08, 0x26, 0x9f, 0x13, 2, 0, 5};
    static const uint8_t conflict[] = {0x70, 5, 0x9f, 0x36, 2, 0, 8};
    struct tlvdb *details = NULL;
    struct tlvdb *response = tlvdb_parse_emv(gpo, sizeof(gpo));
    bool valid = response && emv_collect_detail_fields(&details, response, "GPO") == PM3_SUCCESS;
    tlvdb_free(response);
    response = tlvdb_parse_emv(record, sizeof(record));
    valid = valid && response && emv_collect_detail_fields(&details, response, "Record") == PM3_SUCCESS;
    tlvdb_free(response);

    response = tlvdb_parse_emv(conflict, sizeof(conflict));
    uint8_t output = g_printAndLog;
    g_printAndLog = 0;
    valid = valid && response && emv_collect_detail_fields(&details, response, "Record") == PM3_EWRONGANSWER;
    g_printAndLog = output;
    tlvdb_free(response);

    const struct tlv *counter = tlvdb_get(details, 0x9f36, NULL);
    const struct tlv *last = tlvdb_get(details, 0x9f13, NULL);
    const struct tlv *country = tlvdb_get(details, EMV_ISSUER_COUNTRY, NULL);
    const struct tlv short_atc = {0x9f36, 1, (const uint8_t[]) {7}};
    const struct tlv invalid_country = {EMV_ISSUER_COUNTRY, 2, (const uint8_t[]) {0x08, 0x2a}};
    valid = valid && counter && counter->len == 2 && MemBeToUint2byte(counter->value) == 7 &&
            last && last->len == 2 && MemBeToUint2byte(last->value) == 5 && !tlvdb_get(details, 0x9f17, NULL) &&
            country && country->len == 2 && MemBeToUint2byte(country->value) == 0x0826 &&
            emv_detail_field_status(&short_atc) == PM3_EWRONGANSWER &&
            emv_detail_field_status(&invalid_country) == PM3_EWRONGANSWER;
    tlvdb_free(details);
    PrintAndLogEx(valid ? SUCCESS : FAILED, "EMV reader details %s", valid ? "passed" : "failed");
    return valid ? PM3_SUCCESS : PM3_EWRONGANSWER;
}

static int emv_print_counters(Iso7816CommandChannel channel, const struct tlvdb *fields) {
    static const struct {
        tlv_tag_t tag;
        const char *name;
    } counters[] = {
        {0x9f36, "Application transaction counter"},
        {0x9f13, "Last online ATC"},
        {0x9f17, "Offline PIN tries remaining"},
    };
    bool get_data = true;
    for (size_t i = 0; i < ARRAYLEN(counters); i++) {
        struct tlvdb *response = NULL;
        const struct tlv *field = tlvdb_get(fields, counters[i].tag, NULL);
        if (!field) {
            if (!get_data)
                continue;
            uint8_t buf[APDU_RES_LEN];
            size_t len = 0;
            uint16_t sw = 0;
            int res = EMVGetData(channel, true, counters[i].tag, buf, sizeof(buf), &len, &sw, NULL);
            if (res == PM3_EOPABORTED)
                return res;
            if (!sw) {
                PrintAndLogEx(WARNING, "No reply to GET DATA (%04X)", counters[i].tag);
                get_data = false;
                continue;
            }
            if (res != PM3_SUCCESS || sw != ISO7816_OK)
                continue;
            response = tlvdb_parse_emv(buf, len);
            field = tlvdb_get_tlv(response);
        }
        if (field && field->tag == counters[i].tag && emv_detail_field_status(field) == PM3_SUCCESS) {
            unsigned value = field->len == 1 ? field->value[0] : MemBeToUint2byte(field->value);
            PrintAndLogEx(INFO, "%s (%04X): %u", counters[i].name, counters[i].tag, value);
        } else {
            PrintAndLogEx(WARNING, "Invalid counter data (%04X)", counters[i].tag);
        }
        tlvdb_free(response);
    }
    return PM3_SUCCESS;
}

static int emv_print_application_details(const emv_application_t *app, struct tlvdb *fci_fields,
                                         const struct tlvdb *fields) {
    PrintAndLogEx(INFO, "--- " _CYAN_("Application"));
    const char *label = emv_reader_label(app, fci_fields);
    if (label[0])
        PrintAndLogEx(INFO, "Label.......... " _YELLOW_("%s"), label);

    const struct tlvdb *registered = tlvdb_find_path(fci_fields, (tlv_tag_t[]) {0xbf0c, 0x9f0a, 0});
    emv_print_registered_data(tlvdb_get_tlv(registered), "SELECT");

    emv_print_cardholder_name(fields, "Cardholder.....");

    if (!emv_print_language_preference(tlvdb_get_tlv(tlvdb_find(fci_fields, EMV_LANGUAGE_PREFERENCE)))) {
        PrintAndLogEx(FAILED, "SELECT: invalid language preference (5F2D)");
        return PM3_EWRONGANSWER;
    }
    const struct tlv *country = tlvdb_get(fields, EMV_ISSUER_COUNTRY, NULL);
    const struct tlv *currency = tlvdb_get(fields, EMV_APPLICATION_CURRENCY, NULL);
    const struct tlv *version = tlvdb_get(fields, EMV_APPLICATION_VERSION, NULL);
    if (country)
        PrintAndLogEx(INFO, "Issuer country. %03X", MemBeToUint2byte(country->value));
    if (currency) {
        char code[5];
        snprintf(code, sizeof(code), "%03X", MemBeToUint2byte(currency->value));
        PrintAndLogEx(INFO, "Currency....... %s (%s)", getCurrencyInfo(code), code);
    }
    if (version)
        PrintAndLogEx(INFO, "Version........ 0x%04X", MemBeToUint2byte(version->value));

    static const struct {
        tlv_tag_t tag;
        const char *label;
    } dates[] = {
        {EMV_APPLICATION_EFFECTIVE, "Effective......"},
        {EMV_APPLICATION_EXPIRY,     "Expires........"},
    };
    for (size_t i = 0; i < ARRAYLEN(dates); i++) {
        const struct tlv *date = tlvdb_get(fields, dates[i].tag, NULL);
        if (!date)
            continue;
        PrintAndLogEx(INFO, "%s %02X-%02X-%02X (YY-MM-DD)", dates[i].label,
                      date->value[0], date->value[1], date->value[2]);
    }
    return PM3_SUCCESS;
}

static int emv_print_verification_details(const struct tlvdb *fields, Iso7816CommandChannel channel, emv_context_t context) {
    const struct tlv *cvm = tlvdb_get(fields, 0x8e, NULL);
    const struct tlv *usage = tlvdb_get(fields, 0x9f07, NULL);
    if (cvm || channel == CC_CONTACTLESS) {
        PrintAndLogEx(INFO, "--- " _CYAN_("Cardholder verification"));
        if (cvm && !emv_print_cvm_list(cvm, 0))
            return PM3_EWRONGANSWER;
        if (!cvm)
            PrintAndLogEx(INFO, "No CVM list (8E) returned");
    }
    if (usage && !emv_print_application_usage(usage, context))
        return PM3_EWRONGANSWER;

    // Book 3 v4.4, section 10.6.3: offline authorisation thresholds.
    const struct tlv *lower = tlvdb_get(fields, EMV_LOWER_OFFLINE_LIMIT, NULL);
    const struct tlv *upper = tlvdb_get(fields, EMV_UPPER_OFFLINE_LIMIT, NULL);
    if (lower || upper) {
        PrintAndLogEx(INFO, "--- " _CYAN_("Consecutive offline authorisation limits"));
        if (lower)
            PrintAndLogEx(INFO, "Lower (9F14)... %u transactions", lower->value[0]);
        if (upper)
            PrintAndLogEx(INFO, "Upper (9F23)... %u transactions", upper->value[0]);
    }
    return PM3_SUCCESS;
}

static int emv_print_requested_fields(const struct tlv *pdol, const struct tlvdb *fields, emv_context_t context) {
    const struct {
        const char *name;
        const struct tlv *dol;
    } lists[] = {
        {"PDOL", pdol},
        {"CDOL1", tlvdb_get(fields, EMV_CDOL1, NULL)},
        {"CDOL2", tlvdb_get(fields, EMV_CDOL2, NULL)},
    };
    if (!pdol)
        PrintAndLogEx(INFO, "PDOL (9F38): absent from SELECT");
    for (size_t i = 0; i < ARRAYLEN(lists); i++) {
        const struct tlv *dol = lists[i].dol;
        if (!dol)
            continue;
        size_t length;
        if (!dol_get_length(dol, &length)) {
            PrintAndLogEx(FAILED, "%s (%X): invalid data object list", lists[i].name, dol->tag);
            return PM3_EWRONGANSWER;
        }
        PrintAndLogEx(INFO, "--- " _CYAN_("%s (%X)") "  %zu byte%s requested", lists[i].name, dol->tag,
                      length, length == 1 ? "" : "s");
        emv_print_dol_table(dol, context);
    }
    return PM3_SUCCESS;
}

static void emv_print_record_ranges(const struct tlv *afl) {
    if (!afl || !afl->len) {
        PrintAndLogEx(INFO, "AFL (94): no application records advertised");
        return;
    }

    PrintAndLogEx(INFO, "--- " _CYAN_("Application records (AFL 94)"));
    PrintAndLogEx(INFO, "  SFI | First | Last | ODA records");
    PrintAndLogEx(INFO, "  ----+-------+------+------------");
    size_t offset = 0;
    emv_afl_entry_t entry;
    while (EMVAflNext(afl, &offset, &entry)) {
        PrintAndLogEx(INFO, "  " _YELLOW_("%3u") " | %5u | %4u | %11u",
                      entry.sfi, entry.first_record, entry.last_record, entry.oda_records);
    }
}

static int emv_reader_gpo(Iso7816CommandChannel channel, const struct tlv *pdol, emv_gpo_profiles_t profiles,
                          uint8_t *buf, size_t capacity, size_t *len, uint16_t *sw,
                          struct tlvdb **gpo) {
    *gpo = NULL;
    *sw = 0;
    int res = PM3_EWRONGANSWER;
    for (size_t i = 0; i < profiles.count; i++) {
        uint8_t *encoded = NULL;
        size_t encoded_len = 0;
        *sw = 0;
        res = emv_reader_build_gpo_data(pdol, profiles.modes[i], &encoded, &encoded_len);
        if (res != PM3_SUCCESS)
            return res;

        res = EMVGPO(channel, true, encoded, encoded_len, buf, capacity, len, sw, gpo);
        free(encoded);
        if (res != PM3_EAPDU_FAIL || !*sw)
            break;
    }
    return res;
}

typedef struct {
    Iso7816CommandChannel channel;
    bool verbose;
    bool show_apdu;
    bool continuous;
    bool use_t0;
    bool use_t1;
    bool select_only;
    bool summary;
    bool details;
    bool tags;
    bool log_format;
    uint8_t aid[EMV_AID_MAX_LEN];
    int aid_len;
} emv_reader_options_t;

static bool emv_reader_parse_aid(struct arg_str *argument, emv_reader_options_t *options) {
    if (!argument->count)
        return true;

    if (CLIParamHexToBuf(argument, options->aid, sizeof(options->aid), &options->aid_len))
        return false;

    if (options->aid_len < EMV_AID_MIN_LEN) {
        PrintAndLogEx(FAILED, "--aid requires a full application identifier (%d to %d bytes)",
                      EMV_AID_MIN_LEN, EMV_AID_MAX_LEN);
        return false;
    }
    return true;
}

static int emv_reader_select(Iso7816CommandChannel channel, bool activate, emv_application_t *app,
                             struct tlvdb **fci, uint16_t *sw, bool explicit_aid) {
    uint8_t data[APDU_RES_LEN];
    size_t len = 0;
    *sw = 0;
    int res = EMVSelect(channel, activate, true, app->aid, app->aid_len, data, sizeof(data), &len, sw, NULL);
    if (res != PM3_SUCCESS)
        return res == PM3_EAPDU_FAIL && !*sw ? PM3_ECARDEXCHANGE : res;

    struct tlvdb *response = tlvdb_parse_emv(data, len);
    const struct tlv *name = EMVApplicationName(response);
    // Book 1 v4.4, section 12.4: SELECT must return the chosen full DF name.
    if (!name || name->len != app->aid_len || memcmp(name->value, app->aid, app->aid_len)) {
        if (explicit_aid && name)
            PrintAndLogEx(FAILED, "Card returned AID %s. Supply the full application identifier.",
                          sprint_hex_inrow(name->value, name->len));
        else
            PrintAndLogEx(WARNING, "Invalid SELECT response for %s (%04X). Missing or mismatched DF name",
                          sprint_hex_inrow(app->aid, app->aid_len), *sw);
        tlvdb_free(response);
        return PM3_EWRONGANSWER;
    }
    *fci = response;
    return PM3_SUCCESS;
}

static int emv_reader_select_candidate(Iso7816CommandChannel channel, emv_application_t **apps, emv_application_t *app,
                                       struct tlvdb **fci, uint8_t directory, emv_select_rejection_t *rejection) {
    while (emv_reader_take_application(channel, apps, app)) {
        uint16_t sw;
        int res = emv_reader_select(channel, false, app, fci, &sw, false);
        if (res == PM3_EAPDU_FAIL && sw) {
            if (!rejection->sw) {
                memcpy(rejection->aid, app->aid, app->aid_len);
                rejection->aid_len = app->aid_len;
                rejection->sw = sw;
                rejection->directory = directory;
            }
        } else if (res != PM3_EWRONGANSWER || !sw)
            return res;
    }
    return PM3_ENODATA;
}

static int emv_reader_select_directory(bool activate, uint8_t number, emv_application_t **apps,
                                       emv_application_t *app, struct tlvdb **fci,
                                       emv_select_rejection_t *rejection) {
    for (int attempt = 0; ; attempt++) {
        emv_select_rejection_t rejected = {0};
        int res = EMVReadDirectoryCandidates(activate || attempt, number, apps);
        if (res == PM3_SUCCESS)
            res = emv_reader_select_candidate(CC_CONTACTLESS, apps, app, fci, number, &rejected);
        if (res == PM3_SUCCESS)
            return res;

        EMVFreeApplications(*apps);
        *apps = NULL;
        // Reactivation loses the directory. Retry the whole selection once.
        if (!emv_reader_retry_directory(res, attempt)) {
            if (!rejection->sw && rejected.sw)
                *rejection = rejected;
            return res;
        }
    }
}

static int emv_reader_find_application(Iso7816CommandChannel channel, emv_application_t **apps, emv_application_t *app,
                                       struct tlvdb **fci, emv_select_rejection_t *rejection) {
    uint8_t number = channel == CC_CONTACT ? 1 : 2;
    int res;
    // Search the expected directory first. Plenty of cards carry only one.
    for (int i = 0; i < 2; i++, number = 3 - number) {
        if (channel == CC_CONTACTLESS) {
            res = emv_reader_select_directory(i == 0, number, apps, app, fci, rejection);
            if (res == PM3_SUCCESS) {
                if (number == 1 && rejection->sw) {
                    char rejected_aid[2 * EMV_AID_MAX_LEN + 1];
                    snprintf(rejected_aid, sizeof(rejected_aid), "%s", sprint_hex_inrow(rejection->aid, rejection->aid_len));
                    PrintAndLogEx(WARNING, "PPSE application %s rejected SELECT (%04X). Selected %s from PSE%s%s",
                                  rejected_aid, rejection->sw, sprint_hex_inrow(app->aid, app->aid_len),
                                  app->label[0] ? ": " : "", app->label);
                }
                return res;
            }
        } else {
            res = EMVSearchPSE(channel, i == 0, true, number, false, apps, true, rejection);
            if (res == PM3_SUCCESS)
                break;
        }
        if (res != PM3_EAPDU_FAIL && res != PM3_ENODATA && res != PM3_EWRONGANSWER)
            return res;
    }

    // EMV SEARCH with AID list
    if (res != PM3_SUCCESS)
        res = EMVSearch(channel, true, true, false, apps, false);
    if (res != PM3_SUCCESS)
        return res;
    if (!emv_reader_take_application(channel, apps, app))
        return PM3_ENODATA;
    uint16_t sw;
    res = emv_reader_select(channel, false, app, fci, &sw, false);
    if (res == PM3_EAPDU_FAIL && sw)
        PrintAndLogEx(FAILED, "SELECT failed for %s: %04X - %s", sprint_hex_inrow(app->aid, app->aid_len),
                      sw, GetAPDUCodeDescription(sw >> 8, sw & 0xff));
    return res;
}

static int emv_reader_select_aid(const emv_reader_options_t *options, bool need_context, emv_application_t *app,
                                 struct tlvdb **fci, uint16_t *sw) {
    app->aid_len = options->aid_len;
    memcpy(app->aid, options->aid, app->aid_len);
    bool activate = true;
    if (options->channel == CC_CONTACTLESS && need_context) {
        for (int attempt = 0; ; attempt++) {
            emv_application_t *apps = NULL;
            int res = EMVReadDirectoryCandidates(true, 2, &apps);
            if (res == PM3_SUCCESS) {
                emv_reader_match_aid(app, apps);
                activate = false;
            }
            EMVFreeApplications(apps);
            if (res == PM3_EOPABORTED || res == PM3_EMALLOC)
                return res;
            if (!emv_reader_retry_directory(res, attempt))
                break;
        }
    }
    return emv_reader_select(options->channel, activate, app, fci, sw, true);
}

static bool IfPm3EmvReader(void) {
    return IfPm3Iso14443() || IfPm3Smartcard();
}

// Book 3 v4.4, Annex D: the log descriptor is separate from the AFL.
static int emv_read_log_format(Iso7816CommandChannel channel, const struct tlv *entry, bool display,
                               struct tlvdb **format) {
    *format = NULL;
    if (display)
        PrintAndLogEx(INFO, "--- " _CYAN_("Transaction log format"));
    if (!entry || !entry->len) {
        if (display)
            PrintAndLogEx(INFO, "No transaction log advertised in SELECT");
        return PM3_SUCCESS;
    }
    if (entry->len != 2 || entry->value[0] < 11 || entry->value[0] > 30) {
        PrintAndLogEx(display ? FAILED : WARNING, "Invalid Log Entry (9F4D)");
        return PM3_EWRONGANSWER;
    }
    if (display) {
        PrintAndLogEx(INFO, "SFI......... " _YELLOW_("%u"), entry->value[0]);
        PrintAndLogEx(INFO, "Capacity.... %u %s", entry->value[1], entry->value[1] == 1 ? "entry" : "entries");
    } else if (!entry->value[1]) {
        return PM3_SUCCESS;
    }

    uint8_t buf[APDU_RES_LEN];
    size_t len = 0;
    uint16_t sw = 0;
    int res = EMVGetData(channel, true, 0x9f4f, buf, sizeof(buf), &len, &sw, NULL);
    size_t length;
    res = emv_decode_log_format(res, sw, buf, len, format, &length);
    if (res == PM3_EOPABORTED)
        return res;
    if (res != PM3_SUCCESS) {
        char status[sizeof("status FFFF")];
        if (res == PM3_EWRONGANSWER)
            PrintAndLogEx(display ? FAILED : WARNING, "Invalid Log Format (9F4F)");
        else
            PrintAndLogEx(display ? FAILED : WARNING, "Log Format (9F4F) failed (error %d, %s)", res,
                          emv_format_reply_status(sw, status, sizeof(status)));
    } else if (display) {
        PrintAndLogEx(INFO, "Entry size.. %zu byte%s", length, length == 1 ? "" : "s");
        emv_print_dol_table(tlvdb_get_tlv(*format), EMV_CONTEXT_UNKNOWN);
    }
    return res;
}

static int emv_read_log_records(Iso7816CommandChannel channel, uint8_t sfi, uint8_t count, const struct tlv *format) {
    uint8_t buf[APDU_RES_LEN];
    for (unsigned int number = 1; number <= count; number++) {
        uint16_t sw = 0;
        size_t len = 0;
        int res = EMVReadRecord(channel, true, sfi, number, buf, sizeof(buf), &len, &sw, NULL);
        if (sw == 0x6a83)
            break;
        if (res == PM3_EOPABORTED)
            return res;
        if (res != PM3_SUCCESS)
            continue;

        struct tlvdb *record = dol_parse_ex(format, buf, len, false);
        if (!record) {
            PrintAndLogEx(WARNING, "Invalid transaction log record %u", number);
            continue;
        }

        PrintAndLogEx(INFO, "");
        PrintAndLogEx(INFO, "Transaction log # " _YELLOW_("%u"), number);
        PrintAndLogEx(INFO, "---------------------");
        emv_print_log_record(record);
        tlvdb_free(record);
        PrintAndLogEx(INFO, "");
    }
    return PM3_SUCCESS;
}

typedef struct {
    size_t count;
    struct tlvdb *details;
} emv_record_data_t;

static int emv_read_application_records(const emv_reader_options_t *options, emv_context_t context,
                                        const struct tlv *afl, emv_record_data_t *data) {
    uint8_t buf[APDU_RES_LEN];
    size_t offset = 0;
    emv_afl_entry_t entry;
    while (EMVAflNext(afl, &offset, &entry)) {
        for (unsigned int record = entry.first_record; record <= entry.last_record; record++) {
            size_t len = 0;
            uint16_t sw = 0;
            int res = EMVReadRecord(options->channel, true, entry.sfi, record, buf, sizeof(buf), &len, &sw, NULL);
            if (res != PM3_SUCCESS) {
                char status[sizeof("status FFFF")];
                PrintAndLogEx(FAILED, "Read stopped at SFI %u record %u (error %d, %s)", entry.sfi, record, res,
                              emv_format_reply_status(sw, status, sizeof(status)));
                return res;
            }

            struct tlvdb *decoded = NULL;
            res = EMVDecodeApplicationRecord(entry.sfi, buf, len, &decoded);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(FAILED, "Invalid application record (SFI %u, record %u)", entry.sfi, record);
                return res;
            }
            data->count++;

            if (options->details || options->tags) {
                char source[24];
                snprintf(source, sizeof(source), "SFI %u record %u", entry.sfi, record);
                if (options->tags) {
                    if (decoded)
                        emv_print_tag_map(source, decoded, context);
                    else
                        PrintAndLogEx(INFO, "%s: scheme-specific record format", source);
                }
                if (options->details && decoded)
                    res = emv_collect_detail_fields(&data->details, decoded, source);
            } else if (!options->summary) {
                if (decoded)
                    emv_print_card_details(decoded, options->verbose);
                else
                    emv_parse_card_details(buf, len, options->verbose);
            }
            tlvdb_free(decoded);
            if (res != PM3_SUCCESS)
                return res;
        }
    }
    return PM3_SUCCESS;
}

static int emv_print_reader_details(Iso7816CommandChannel channel, emv_context_t context, const emv_application_t *app,
                                    struct tlvdb *fci_fields, const struct tlvdb *gpo, const struct tlvdb *fields) {
    int res = emv_print_application_details(app, fci_fields, fields);
    if (res != PM3_SUCCESS)
        return res;

    if (gpo) {
        res = emv_print_counters(channel, fields);
        if (res != PM3_SUCCESS)
            return res;
        res = emv_print_verification_details(fields, channel, context);
        if (res != PM3_SUCCESS)
            return res;
        if (context == EMV_CONTEXT_KERNEL_3) {
            bool visa = GetCardPSVendor(app->aid, app->aid_len) == CV_VISA;
            if (!emv_print_kernel3_ctq(gpo, visa))
                return PM3_EWRONGANSWER;
        }
        emv_print_aip(EMVGPOField(gpo, 0x82), context);
        emv_print_record_ranges(EMVGPOField(gpo, 0x94));
    }
    const struct tlv *pdol = tlvdb_get_tlv(tlvdb_find(fci_fields, EMV_PDOL));
    return emv_print_requested_fields(pdol, fields, context);
}

static int emv_read_application_data(const emv_reader_options_t *options, emv_context_t context,
                                     const emv_application_t *app, struct tlvdb *fci_fields, struct tlvdb *gpo) {
    emv_record_data_t data = {0};
    int res = PM3_SUCCESS;
    if (options->details)
        res = emv_collect_detail_fields(&data.details, gpo, "GPO");
    if (res == PM3_SUCCESS)
        res = emv_read_application_records(options, context, EMVGPOField(gpo, 0x94), &data);
    if (res == PM3_SUCCESS && options->details)
        res = emv_print_reader_details(options->channel, context, app, fci_fields, gpo, data.details);

    if (res == PM3_SUCCESS) {
        if (data.count) {
            PrintAndLogEx(SUCCESS, "Application records read: %zu", data.count);
        } else {
            PrintAndLogEx(SUCCESS, "Application data received in GPO");
            if (!options->details)
                PrintAndLogEx(INFO, "No separate records advertised");
        }
    }
    tlvdb_free(data.details);
    return res;
}

static int emv_run_reader(const emv_reader_options_t *options) {
    Iso7816CommandChannel channel = options->channel;
    bool skip_gpo = options->select_only || options->log_format;
    bool need_context = !skip_gpo || options->details || options->tags;
    if (options->select_only && options->log_format) {
        PrintAndLogEx(FAILED, "--log-format cannot be combined with --select-only");
        return PM3_EINVARG;
    }

    const char *report = NULL;
    if (options->summary)
        report = "--summary";
    else if (options->details)
        report = "--details";
    else if (options->tags)
        report = "--tags";
    else if (options->log_format)
        report = "--log-format";
    if (report && options->verbose) {
        PrintAndLogEx(FAILED, "--verbose cannot be combined with %s", report);
        return PM3_EINVARG;
    }

    if (emv_set_protocol(options->use_t0, options->use_t1, channel) != PM3_SUCCESS) {
        return PM3_EINVARG;
    }

    const bool available = channel == CC_CONTACT ? IfPm3Smartcard() : IfPm3Iso14443();
    if (!available) {
        PrintAndLogEx(FAILED, channel == CC_CONTACT ? "Contact reading requires a smartcard interface" :
                      "Contactless reading requires an ISO 14443 interface");
        return PM3_EDEVNOTSUPP;
    }

    if (options->continuous) {
        PrintAndLogEx(INFO, "Press " _GREEN_("<Enter>") " to exit");
    }

    bool old_logging = GetAPDULogging();
    SetAPDULogging(options->verbose || options->show_apdu);

    uint8_t buf[APDU_RES_LEN] = {0};
    size_t len = 0;
    int res = 0;
    uint16_t sw = 0;
    char status[sizeof("status FFFF")];
    emv_application_t *apps = NULL;
    bool try_next = false;

    do {
        if (options->continuous && kbd_enter_pressed()) {
            break;
        }

        emv_application_t app = {0};
        struct tlvdb *fci = NULL;
        if (options->aid_len) {
            sw = 0;
            res = emv_reader_select_aid(options, need_context, &app, &fci, &sw);
            if (res != PM3_SUCCESS) {
                PrintAndLogEx(FAILED, "Application SELECT failed (error %d, %s)", res,
                              emv_format_reply_status(sw, status, sizeof(status)));
                DropFieldEx(channel);
                if (res == PM3_EOPABORTED)
                    break;
                continue;
            }
        } else {
            emv_select_rejection_t rejection = {0};
            if (try_next) {
                try_next = false;
                res = emv_reader_select_candidate(channel, &apps, &app, &fci, 2, &rejection);
            } else {
                EMVFreeApplications(apps);
                apps = NULL;
                res = emv_reader_find_application(channel, &apps, &app, &fci, &rejection);
            }
            if (res != PM3_SUCCESS) {
                if (res == PM3_ENODATA && rejection.sw) {
                    PrintAndLogEx(FAILED, "SELECT failed for %s (advertised by %s): %04X - %s",
                                  sprint_hex_inrow(rejection.aid, rejection.aid_len),
                                  rejection.directory == 1 ? "PSE" : "PPSE", rejection.sw,
                                  GetAPDUCodeDescription(rejection.sw >> 8, rejection.sw & 0xff));
                    res = PM3_EAPDU_FAIL;
                } else if (res == PM3_ENODATA)
                    PrintAndLogEx(FAILED, "No EMV application available for automatic selection");
                else if (res == PM3_ECARDEXCHANGE)
                    PrintAndLogEx(FAILED, "EMV application search stopped without a status word");
                else if (res != PM3_EOPABORTED && res != PM3_EAPDU_FAIL)
                    PrintAndLogEx(FAILED, "EMV application search failed (error %d)", res);
                if (channel == CC_CONTACT && !rejection.sw &&
                        (res == PM3_ECARDEXCHANGE || res == PM3_ETIMEOUT || res == PM3_ERFTRANS ||
                         res == PM3_ESOFT || res == ISO7816_ERR_SHORT_REPLY))
                    PrintAndLogEx(HINT, "Hint: Is a card in the slot? Try `" _YELLOW_("smart info") "`");
                DropFieldEx(channel);
                if (res == PM3_EOPABORTED)
                    break;
                continue;
            }
        }

        struct tlvdb *fci_fields = EMVApplicationFCIFields(fci);
        if (options->select_only || report) {
            const char *label = options->summary && !options->details ? emv_reader_label(&app, fci_fields) : "";
            PrintAndLogEx(SUCCESS, "Selected application: " _YELLOW_("%s") "%s%s",
                          sprint_hex_inrow(app.aid, app.aid_len), label[0] ? " - " : "", label);
        }
        const struct tlv *pdol = tlvdb_get_tlv(tlvdb_find(fci_fields, EMV_PDOL));
        emv_context_t context = EMVApplicationContext(channel, &app);
        if (options->tags)
            emv_print_tag_map("Application SELECT", fci, context);
        if (context == EMV_CONTEXT_UNKNOWN && need_context) {
            char kernel[64];
            PrintAndLogEx(INFO, "%s", emv_generic_kernel(&app, kernel, sizeof(kernel)));
        }
        // decode application parts
        if (!skip_gpo && !report)
            emv_print_card_details(fci, options->verbose);
        if (skip_gpo && options->details)
            res = emv_print_reader_details(channel, context, &app, fci_fields, NULL, NULL);

        // transaction log information
        const struct tlv *log_entry = NULL;
        struct tlvdb *log_format = NULL;
        bool verbose_read = options->verbose && !skip_gpo;
        if (verbose_read)
            res = emv_print_counters(channel, NULL);

        // try getting the LOG TEMPLATE.
        if (res == PM3_SUCCESS && (options->log_format || verbose_read)) {
            log_entry = tlvdb_get_tlv(tlvdb_find_path(fci_fields, (tlv_tag_t[]) {0xbf0c, 0x9f4d, 0}));
            int log_res = emv_read_log_format(channel, log_entry, options->log_format, &log_format);
            // A verbose read can continue without a transaction log.
            if (options->log_format || log_res == PM3_EOPABORTED)
                res = log_res;
        }
        if (skip_gpo || res != PM3_SUCCESS) {
            tlvdb_free(log_format);
            tlvdb_free(fci);
            DropFieldEx(channel);
            if (res == PM3_EOPABORTED)
                break;
            continue;
        }

        emv_gpo_profiles_t profiles = emv_reader_gpo_profiles(&app, context, options->aid_len != 0, pdol);
        struct tlvdb *gpo = NULL;
        res = emv_reader_gpo(channel, pdol, profiles, buf, sizeof(buf), &len, &sw, &gpo);
        try_next = emv_reader_try_next_application(&apps, &app, profiles, res, sw);

        if (try_next)
            PrintAndLogEx(INFO, "GPO rejected (%04X), trying the next application", sw);
        else if (res != PM3_SUCCESS)
            PrintAndLogEx(FAILED, "GPO failed (error %d, %s)", res,
                          emv_format_reply_status(sw, status, sizeof(status)));
        else if (!EMVCheckGPOContext(gpo, context))
            res = PM3_EWRONGANSWER;

        if (res != PM3_SUCCESS) {
            tlvdb_free(gpo);
            tlvdb_free(log_format);
            tlvdb_free(fci);
            if (res == PM3_EOPABORTED)
                break;
            if (!try_next)
                DropFieldEx(channel);
            continue;
        }
        if (report)
            PrintAndLogEx(INFO, "Processing options: template %02X", tlvdb_get_tlv(gpo)->tag);
        else
            emv_print_card_details(gpo, options->verbose);
        if (options->tags)
            emv_print_tag_map("GPO", gpo, context);

        res = emv_read_application_data(options, context, &app, fci_fields, gpo);

        // only check for logs file if we found 0x9F4D
        if (res == PM3_SUCCESS && log_entry && log_format)
            res = emv_read_log_records(channel, log_entry->value[0], log_entry->value[1], tlvdb_get_tlv(log_format));

        // free tlv object
        tlvdb_free(log_format);
        tlvdb_free(gpo);
        tlvdb_free(fci);
        if (res == PM3_EOPABORTED)
            break;
        PrintAndLogEx(INFO, "");
    } while (try_next || options->continuous);

    EMVFreeApplications(apps);
    DropFieldEx(channel);

    SetAPDULogging(old_logging);
    return res;
}

static int CmdEMVReader(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "emv reader",
                  "Read an EMV application. The default interface is contactless.\n"
                  "--summary reads the same application records as a normal read.\n"
                  "-v is incompatible with --summary, --details, --tags and --log-format.",
                  "emv reader --summary                          -> show the app and record count\n"
                  "emv reader -a                                 -> trace APDUs without reading the transaction log\n"
                  "emv reader --details                          -> show the application report\n"
                  "emv reader --tags                             -> list tag names and lengths\n"
                  "emv reader --log-format                       -> read the log layout before GPO\n"
                  "emv reader --aid A0000000041010 --select-only -> select an app and stop\n"
                  "emv reader -w --t1                            -> read an inserted T=1 card\n"
                  "emv reader -@                                 -> poll until Enter is pressed");
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("w", "wired", "Use the contact interface"),
        arg_lit0("v", "verbose", "Show details and APDUs and try to read the transaction log"),
        arg_lit0("a", "apdu", "Show raw APDU requests and responses, even with --summary"),
        arg_lit0("@", NULL, "Continuous reader mode"),
        arg_lit0(NULL, "t0", "Use protocol T=0 on the contact interface (default)"),
        arg_lit0(NULL, "t1", "Use protocol T=1 on the contact interface"),
        arg_lit0(NULL, "select-only", "Stop after application SELECT, before GPO"),
        arg_lit0(NULL, "summary", "Show the AID, label, GPO template and record count"),
        arg_lit0(NULL, "details", "Show application settings, counters, verification rules and requested fields"),
        arg_lit0(NULL, "tags", "Show tag names and lengths by response"),
        arg_lit0(NULL, "log-format", "Read the transaction log layout after SELECT and stop before GPO"),
        arg_str0(NULL, "aid", "<hex>", "Select the full application identifier directly"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    emv_reader_options_t options = {
        .channel = arg_get_lit(ctx, 1) ? CC_CONTACT : CC_CONTACTLESS,
        .verbose = arg_get_lit(ctx, 2),
        .show_apdu = arg_get_lit(ctx, 3),
        .continuous = arg_get_lit(ctx, 4),
        .use_t0 = arg_get_lit(ctx, 5),
        .use_t1 = arg_get_lit(ctx, 6),
        .select_only = arg_get_lit(ctx, 7),
        .summary = arg_get_lit(ctx, 8),
        .details = arg_get_lit(ctx, 9),
        .tags = arg_get_lit(ctx, 10),
        .log_format = arg_get_lit(ctx, 11),
    };
    bool valid_aid = emv_reader_parse_aid(arg_get_str(ctx, 12), &options);
    CLIParserFree(ctx);
    return valid_aid ? emv_run_reader(&options) : PM3_EINVARG;
}

static command_t CommandTable[] =  {
    {"-----------", CmdHelp,                        AlwaysAvailable, "----------------------- " _CYAN_("General") " -----------------------"},
    {"help",        CmdHelp,                        AlwaysAvailable, "This help"},
    {"list",        CmdEMVList,                     AlwaysAvailable, "List ISO7816 history"},
    {"test",        CmdEMVTest,                     AlwaysAvailable, "Perform EMV self tests"},
    {"-----------", CmdHelp,                        IfPm3EmvReader,  "---------------------- " _CYAN_("Operations") " ---------------------"},
    {"challenge",   CmdEMVGenerateChallenge,        IfPm3Iso14443,   "Generate challenge"},
    {"exec",        CmdEMVExec,                     IfPm3Iso14443,   "Executes EMV contactless transaction"},
    {"genac",       CmdEMVAC,                       IfPm3Iso14443,   "Generate ApplicationCryptogram"},
    {"gpo",         CmdEMVGPO,                      IfPm3Iso14443,   "Execute GetProcessingOptions"},
    {"intauth",     CmdEMVInternalAuthenticate,     IfPm3Iso14443,   "Internal authentication"},
    {"pse",         CmdEMVPPSE,                     IfPm3Iso14443,   "Select a payment directory or list its contactless applications"},
    {"reader",      CmdEMVReader,                   IfPm3EmvReader,  "Read an application on a card"},
    {"readrec",     CmdEMVReadRecord,               IfPm3Iso14443,   "Read one application record"},
    {"roca",        CmdEMVRoca,                     IfPm3Iso14443,   "Extract public keys and run ROCA test"},
    {"scan",        CmdEMVScan,                     IfPm3Iso14443,   "Scan EMV card and save it contents to json file for emulator"},
    {"search",      CmdEMVSearch,                   IfPm3Iso14443,   "Find applications using the client's list of AIDs"},
    {"select",      CmdEMVSelect,                   IfPm3Iso14443,   "Select applet"},
    {"-----------", CmdHelp,                        IfPm3Smartcard,  "---------------------- " _CYAN_("Simulation") " ---------------------"},
    {"smart2nfc",   CmdEMVSmartToNFC,               IfPm3Smartcard,  "Complete transaction as a nfc smart card, using the ISO-7816 interface for auth"},
    /*
    {"getrng",      CmdEMVGetrng,                   IfPm3Iso14443,   "Get random number from terminal"},
    {"eload",       CmdEmvELoad,                    IfPm3Iso14443,   "Load EMV tag into device"},
    {"dump",        CmdEmvDump,                     IfPm3Iso14443,   "Dump EMV tag values"},
    {"sim",         CmdEmvSim,                      IfPm3Iso14443,   "Simulate EMV tag"},
    {"clone",       CmdEmvClone,                    IfPm3Iso14443,   "Cone an EMV tag"},
    */
    {NULL, NULL, NULL, NULL}
};

static int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}

int CmdEMV(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}
