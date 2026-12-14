//-----------------------------------------------------------------------------
// Borrowed initially from https://github.com/lumag/emv-tools/
// Copyright (C) 2012, 2015 Dmitry Eremin-Solenikov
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
// libopenemv - a library to work with EMV family of smart cards
//-----------------------------------------------------------------------------

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include "emv_tags.h"
#include "emv/dol.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "commonutil.h"
#include "ui.h"

enum emv_tag_t {
    EMV_TAG_GENERIC,
    EMV_TAG_BITMASK,
    EMV_TAG_DOL,
    EMV_TAG_CVM_LIST,
    EMV_TAG_AFL,
    EMV_TAG_AUC,
    EMV_TAG_STRING,
    EMV_TAG_NUMERIC,
    EMV_TAG_COMPRESSED_NUMERIC,
    EMV_TAG_YYMMDD,
    EMV_TAG_CVR,
    EMV_TAG_CID,
};

struct emv_tag {
    tlv_tag_t tag;
    const char *name;
    enum emv_tag_t type;
    const void *data;
};

struct emv_tag_bit {
    unsigned bit;
    const char *name;
};

#define EMV_BIT(byte, bit) ((byte - 1) * 8 + (8 - bit))
#define EMV_BIT_FINISH { (~0), NULL }

static const struct emv_tag_bit EMV_AIP[] = {
    { EMV_BIT(1, 7), "SDA supported" },
    { EMV_BIT(1, 6), "DDA supported" },
    { EMV_BIT(1, 5), "Cardholder verification is supported" },
    { EMV_BIT(1, 4), "Terminal risk management is to be performed" },
    { EMV_BIT(1, 3), "Issuer authentication is supported" },
    { EMV_BIT(1, 2), "Reserved for use by the EMV Contactless Specifications" },
    { EMV_BIT(1, 1), "CDA supported" },
    { EMV_BIT(2, 8), "Defined by the contactless kernel" },
    { EMV_BIT(2, 7), "Reserved for use by the EMV Contactless Specifications" },
    { EMV_BIT(2, 6), "Reserved for use by the EMV Contactless Specifications" },
    { EMV_BIT(2, 1), "Reserved for use by the EMV Contactless Specifications" },
    EMV_BIT_FINISH,
};

// Book 3 v4.4, Annex C2, Table 42.
static const struct {
    const char *name;
    unsigned int domestic;
    unsigned int international;
    bool kernel3;
} EMV_AUC[] = {
    { "Cash", EMV_BIT(1, 8), EMV_BIT(1, 7), true },
    { "Goods", EMV_BIT(1, 6), EMV_BIT(1, 5), false },
    { "Services", EMV_BIT(1, 4), EMV_BIT(1, 3), false },
    { "Cashback", EMV_BIT(2, 8), EMV_BIT(2, 7), true },
};
#define EMV_AUC_ATM EMV_BIT(1, 2)
#define EMV_AUC_OTHER_TERMINAL EMV_BIT(1, 1)

static const struct emv_tag_bit EMV_TVR[] = {
    { EMV_BIT(1, 8), "Offline data authentication was not performed" },
    { EMV_BIT(1, 7), "SDA failed" },
    { EMV_BIT(1, 6), "ICC data missing" },
    { EMV_BIT(1, 5), "Card appears on terminal exception file" },
    { EMV_BIT(1, 4), "DDA failed" },
    { EMV_BIT(1, 3), "CDA failed" },
    { EMV_BIT(1, 2), "SDA selected" },
    { EMV_BIT(2, 8), "ICC and terminal have different application versions" },
    { EMV_BIT(2, 7), "Expired application" },
    { EMV_BIT(2, 6), "Application not yet effective" },
    { EMV_BIT(2, 5), "Requested service not allowed for card product" },
    { EMV_BIT(2, 4), "New card" },
    { EMV_BIT(3, 8), "Cardholder verification was not successful" },
    { EMV_BIT(3, 7), "Unrecognised CVM" },
    { EMV_BIT(3, 6), "PIN Try Limit exceeded" },
    { EMV_BIT(3, 5), "PIN entry required and PIN pad not present or not working" },
    { EMV_BIT(3, 4), "PIN entry required, PIN pad present, but PIN was not entered" },
    { EMV_BIT(3, 3), "Online PIN entered" },
    { EMV_BIT(4, 8), "Transaction exceeds floor limit" },
    { EMV_BIT(4, 7), "Lower consecutive offline limit exceeded" },
    { EMV_BIT(4, 6), "Upper consecutive offline limit exceeded" },
    { EMV_BIT(4, 5), "Transaction selected randomly for online processing" },
    { EMV_BIT(4, 4), "Merchant forced transaction online" },
    { EMV_BIT(5, 8), "Default TDOL used" },
    { EMV_BIT(5, 7), "Issuer authentication failed" },
    { EMV_BIT(5, 6), "Script processing failed before final GENERATE AC" },
    { EMV_BIT(5, 5), "Script processing failed after final GENERATE AC" },
    { EMV_BIT(5, 4), "Reserved for use by the EMV Contactless Specifications" },
    { EMV_BIT(5, 3), "Reserved for use by the EMV Contactless Specifications" },
    { EMV_BIT(5, 2), "Reserved for use by the EMV Contactless Specifications" },
    { EMV_BIT(5, 1), "Reserved for use by the EMV Contactless Specifications" },
    EMV_BIT_FINISH,
};

// Book C-3 v2.11, Annex A.2.
static const struct emv_tag_bit EMV_CTQ[] = {
    { EMV_BIT(1, 8), "Online PIN Required" },
    { EMV_BIT(1, 7), "Signature Required" },
    { EMV_BIT(1, 6), "Go Online if Offline Data Authentication Fails and Reader is online capable" },
    { EMV_BIT(1, 5), "Switch interface if offline data authentication fails and the reader supports contact chip" },
    { EMV_BIT(1, 4), "Go Online if Application Expired" },
    { EMV_BIT(1, 3), "Switch Interface for Cash Transactions" },
    { EMV_BIT(1, 2), "Switch Interface for Cashback Transactions" },
    { EMV_BIT(2, 8), "Consumer Device CVM Performed" },
    { EMV_BIT(2, 7), "Card supports Issuer Update Processing at the POS" },
    EMV_BIT_FINISH,
};

static const struct emv_tag_bit EMV_TTQ[] = {
    { EMV_BIT(1, 8), "MSD supported" },
    { EMV_BIT(1, 7), "VSDC supported" },
    { EMV_BIT(1, 6), "qVSDC supported" },
    { EMV_BIT(1, 5), "EMV contact chip supported" },
    { EMV_BIT(1, 4), "Offline-only reader" },
    { EMV_BIT(1, 3), "Online PIN supported" },
    { EMV_BIT(1, 2), "Signature supported" },
    { EMV_BIT(1, 1), "Offline Data Authentication (ODA) for Online Authorizations supported\nWarning!!!! Readers compliant to this specification set TTQ byte 1 bit 1 (this field) to 0b" },
    { EMV_BIT(2, 8), "Online cryptogram required" },
    { EMV_BIT(2, 7), "CVM required" },
    { EMV_BIT(2, 6), "(Contact Chip) Offline PIN supported" },
    { EMV_BIT(3, 8), "Issuer Update Processing supported" },
    { EMV_BIT(3, 7), "Mobile functionality supported (Consumer Device CVM)" },
    EMV_BIT_FINISH,
};

static const struct emv_tag_bit EMV_CVR[] = {
    // mask 0F 0F F0 0F
    { EMV_BIT(1, 4), "CDA Performed" },
    { EMV_BIT(1, 3), "Offline DDA Performed" },
    { EMV_BIT(1, 2), "Issuer Authentication Not Performed" },
    { EMV_BIT(1, 1), "Issuer Authentication performed and Failed" },
    { EMV_BIT(2, 4), "Offline PIN Verification Performed" },
    { EMV_BIT(2, 3), "Offline PIN Verification Performed and PIN Not Successfully Verified" },
    { EMV_BIT(2, 2), "PIN Try Limit Exceeded" },
    { EMV_BIT(2, 1), "Last Online Transaction Not Completed" },
    { EMV_BIT(3, 8), "Lower Offline Transaction Count Limit Exceeded" },
    { EMV_BIT(3, 7), "Upper Offline Transaction Count Limit Exceeded" },
    { EMV_BIT(3, 6), "Lower Cumulative Offline Amount Limit Exceeded" },
    { EMV_BIT(3, 5), "Upper Cumulative Offline Amount Limit Exceeded" },
    { EMV_BIT(4, 4), "Issuer script processing failed on last transaction" },
    { EMV_BIT(4, 3), "Offline data authentication failed on previous transaction and transaction declined offline" },
    { EMV_BIT(4, 2), "Go Online on Next Transaction Was Set" },
    { EMV_BIT(4, 1), "Unable to go Online" },
    EMV_BIT_FINISH,
};

// All Data Elements by Tags used in TLV structure (according to the EMV 4.2 Standard )
// https://www.eftlab.co.uk/index.php/site-map/knowledge-base/145-emv-nfc-tags
// http://dexterous-programmer.blogspot.in/2012/05/emv-tags.html
static const struct emv_tag emv_tags[] = {
    // internal
    { 0x00,     "Unknown ???",                                                 EMV_TAG_GENERIC,  NULL },
    { 0x01,     "",                                                            EMV_TAG_STRING,   NULL }, // string for headers
    { 0x02,     "Raw data",                                                    EMV_TAG_GENERIC,  NULL }, // data
    { 0x06,     "Object Identifier (OID)",                                     EMV_TAG_GENERIC,  NULL },
    { 0x20,     "Cardholder Verification Results (CVR)",                       EMV_TAG_CVR,      NULL }, // not standard!
    { 0x21,     "Input list for Offline Data Authentication",                  EMV_TAG_GENERIC,  NULL }, // not standard! data for "Offline Data Authentication" come from "read records" command. (EMV book3 10.3)

    // EMV
    { 0x41,     "Country code and national data",                              EMV_TAG_GENERIC,  NULL },
    { 0x42,     "Issuer Identification Number (IIN)",                          EMV_TAG_GENERIC,  NULL },
    { 0x4f,     "Application Dedicated File (ADF) Name",                       EMV_TAG_GENERIC,  NULL },
    { 0x50,     "Application Label",                                           EMV_TAG_STRING,   NULL },
    { 0x51,     "File reference data element",                                 EMV_TAG_GENERIC,  NULL },
    { 0x52,     "Command APDU",                                                EMV_TAG_GENERIC,  NULL },
    { 0x53,     "Discretionary data (or template)",                            EMV_TAG_GENERIC,  NULL },
    { 0x56,     "Track 1 Data",                                                EMV_TAG_GENERIC,  NULL },
    { 0x57,     "Track 2 Equivalent Data",                                     EMV_TAG_GENERIC,  NULL },
    { 0x5a,     "Application Primary Account Number (PAN)",                    EMV_TAG_COMPRESSED_NUMERIC,  NULL },
    { 0x5f20,   "Cardholder Name",                                             EMV_TAG_STRING,   NULL },
    { 0x5f24,   "Application Expiration Date",                                 EMV_TAG_YYMMDD,   NULL },
    { 0x5f25,   "Application Effective Date",                                  EMV_TAG_YYMMDD,   NULL },
    { 0x5f28,   "Issuer Country Code",                                         EMV_TAG_NUMERIC,  NULL },
    { 0x5f2a,   "Transaction Currency Code",                                   EMV_TAG_NUMERIC,  NULL },
    { 0x5f2d,   "Language Preference",                                         EMV_TAG_STRING,   NULL },
    { 0x5f30,   "Service Code",                                                EMV_TAG_NUMERIC,  NULL },
    { 0x5f34,   "Application Primary Account Number (PAN) Sequence Number",    EMV_TAG_NUMERIC,  NULL },
    { 0x5f36,   "Transaction Currency Exponent",                               EMV_TAG_NUMERIC,  NULL },
    { 0x5f50,   "Issuer URL",                                                  EMV_TAG_STRING,   NULL },
    { 0x5f53,   "International Bank Account Number (IBAN)",                    EMV_TAG_GENERIC,  NULL },
    { 0x5f54,   "Bank Identifier Code (BIC)",                                  EMV_TAG_GENERIC,  NULL },
    { 0x5f55,   "Issuer Country Code (alpha2 format)",                         EMV_TAG_STRING,   NULL },
    { 0x5f56,   "Issuer Country Code (alpha3 format)",                         EMV_TAG_STRING,   NULL },
    { 0x5f57,   "Account Type",                                                EMV_TAG_NUMERIC,  NULL },

    { 0x61,     "Application Template",                                        EMV_TAG_GENERIC,  NULL },
    { 0x6f,     "File Control Information (FCI) Template",                     EMV_TAG_GENERIC,  NULL },
    { 0x70,     "READ RECORD Response Message Template",                       EMV_TAG_GENERIC,  NULL },
    { 0x71,     "Issues Script Template 1",                                    EMV_TAG_GENERIC,  NULL },
    { 0x72,     "Issues Script Template 2",                                    EMV_TAG_GENERIC,  NULL },
    { 0x73,     "Directory Discretionary Template",                            EMV_TAG_GENERIC,  NULL },
    { 0x77,     "Response Message Template Format 2",                          EMV_TAG_GENERIC,  NULL },
    { 0x80,     "Response Message Template Format 1",                          EMV_TAG_GENERIC,  NULL },
    { 0x81,     "Amount, Authorised (Binary)",                                 EMV_TAG_GENERIC,  NULL },
    { 0x82,     "Application Interchange Profile",                             EMV_TAG_BITMASK,  &EMV_AIP },
    { 0x83,     "Command Template",                                            EMV_TAG_GENERIC,  NULL },
    { 0x84,     "Dedicated File (DF) Name",                                    EMV_TAG_GENERIC,  NULL },
    { 0x86,     "Issuer Script Command",                                       EMV_TAG_GENERIC,  NULL },
    { 0x87,     "Application Priority Indicator",                              EMV_TAG_GENERIC,  NULL },
    { 0x88,     "Short File Identifier (SFI)",                                 EMV_TAG_GENERIC,  NULL },
    { 0x89,     "Authorisation Code",                                          EMV_TAG_GENERIC,  NULL },
    { 0x8a,     "Authorisation Response Code",                                 EMV_TAG_GENERIC,  NULL },
    { 0x8c,     "Card Risk Management Data Object List 1 (CDOL1)",             EMV_TAG_DOL,      NULL },
    { 0x8d,     "Card Risk Management Data Object List 2 (CDOL2)",             EMV_TAG_DOL,      NULL },
    { 0x8e,     "Cardholder Verification Method (CVM) List",                   EMV_TAG_CVM_LIST, NULL },
    { 0x8f,     "Certification Authority Public Key Index",                    EMV_TAG_GENERIC,  NULL },
    { 0x90,     "Issuer Public Key Certificate",                               EMV_TAG_GENERIC,  NULL },
    { 0x91,     "Issuer Authentication Data",                                  EMV_TAG_GENERIC,  NULL },
    { 0x92,     "Issuer Public Key Remainder",                                 EMV_TAG_GENERIC,  NULL },
    { 0x93,     "Signed Static Application Data",                              EMV_TAG_GENERIC,  NULL },
    { 0x94,     "Application File Locator (AFL)",                              EMV_TAG_AFL,      NULL },
    { 0x95,     "Terminal Verification Results",                               EMV_TAG_GENERIC,  NULL },
    { 0x97,     "Transaction Certificate Data Object List (TDOL)",             EMV_TAG_GENERIC,  NULL },
    { 0x98,     "Transaction Certificate (TC) Hash Value",                     EMV_TAG_GENERIC,  NULL },
    { 0x99,     "Transaction Personal Identification Number (PIN) Data",       EMV_TAG_GENERIC,  NULL },
    { 0x9a,     "Transaction Date",                                            EMV_TAG_YYMMDD,   NULL },
    { 0x9b,     "Transaction Status Information",                              EMV_TAG_GENERIC,  NULL },
    { 0x9c,     "Transaction Type",                                            EMV_TAG_NUMERIC,  NULL },
    { 0x9d,     "Directory Definition File (DDF) Name",                        EMV_TAG_GENERIC,  NULL },

    { 0x9f01,   "Acquirer Identifier",                                         EMV_TAG_NUMERIC,  NULL },
    { 0x9f02,   "Amount, Authorised (Numeric)",                                EMV_TAG_NUMERIC,  NULL },
    { 0x9f03,   "Amount, Other (Numeric)",                                     EMV_TAG_NUMERIC,  NULL },
    { 0x9f04,   "Amount, Other (Binary)",                                      EMV_TAG_GENERIC,  NULL },
    { 0x9f05,   "Application Discretionary Data",                              EMV_TAG_GENERIC,  NULL },
    { 0x9f07,   "Application Usage Control",                                   EMV_TAG_AUC,      NULL },
    { 0x9f08,   "Application Version Number",                                  EMV_TAG_GENERIC,  NULL },
    { 0x9f09,   "Application Version Number - terminal",                       EMV_TAG_GENERIC,  NULL },
    { 0x9f0a,   "Application Selection Registered Proprietary Data",           EMV_TAG_GENERIC,  NULL }, // https://blog.ul-ts.com/posts/electronic-card-identifier-one-more-step-for-mif-compliance/
    { 0x9f0b,   "Cardholder Name Extended",                                    EMV_TAG_STRING,   NULL },
    { 0x9f0d,   "Issuer Action Code - Default",                                EMV_TAG_BITMASK,  &EMV_TVR },
    { 0x9f0e,   "Issuer Action Code - Denial",                                 EMV_TAG_BITMASK,  &EMV_TVR },
    { 0x9f0f,   "Issuer Action Code - Online",                                 EMV_TAG_BITMASK,  &EMV_TVR },
    { 0x9f10,   "Issuer Application Data",                                     EMV_TAG_GENERIC,  NULL },
    { 0x9f11,   "Issuer Code Table Index",                                     EMV_TAG_NUMERIC,  NULL },
    { 0x9f12,   "Application Preferred Name",                                  EMV_TAG_STRING,   NULL },
    { 0x9f13,   "Last Online Application Transaction Counter (ATC) Register",  EMV_TAG_GENERIC,  NULL },
    { 0x9f14,   "Lower Consecutive Offline Limit",                             EMV_TAG_GENERIC,  NULL },
    { 0x9f15,   "Merchant Category Code",                                      EMV_TAG_NUMERIC,  NULL },
    { 0x9f16,   "Merchant Identifier",                                         EMV_TAG_STRING,   NULL },
    { 0x9f17,   "Personal Identification Number (PIN) Try Counter",            EMV_TAG_GENERIC,  NULL },
    { 0x9f18,   "Issuer Script Identifier",                                    EMV_TAG_GENERIC,  NULL },
    { 0x9f19,   "Token Requestor ID",                                          EMV_TAG_GENERIC,  NULL },
    { 0x9f1a,   "Terminal Country Code",                                       EMV_TAG_NUMERIC,  NULL },
    { 0x9f1b,   "Terminal Floor Limit",                                        EMV_TAG_GENERIC,  NULL },
    { 0x9f1c,   "Terminal Identification",                                     EMV_TAG_STRING,   NULL },
    { 0x9f1d,   "Terminal Risk Management Data",                               EMV_TAG_GENERIC,  NULL },
    { 0x9f1e,   "Interface Device (IFD) Serial Number",                        EMV_TAG_STRING,   NULL },
    { 0x9f1f,   "Track 1 Discretionary Data",                                  EMV_TAG_STRING,   NULL },
    { 0x9f20,   "Track 2 Discretionary Data",                                  EMV_TAG_COMPRESSED_NUMERIC,   NULL },
    { 0x9f21,   "Transaction Time",                                            EMV_TAG_NUMERIC,  NULL },
    { 0x9f22,   "Certification Authority Public Key Index - Terminal",         EMV_TAG_GENERIC,  NULL },
    { 0x9f23,   "Upper Consecutive Offline Limit",                             EMV_TAG_GENERIC,  NULL },
    { 0x9f24,   "Payment Account Reference (PAR)",                             EMV_TAG_GENERIC,  NULL },
    { 0x9f25,   "Last 4 Digits of PAN",                                        EMV_TAG_GENERIC,  NULL },
    { 0x9f26,   "Application Cryptogram",                                      EMV_TAG_GENERIC,  NULL },
    { 0x9f27,   "Cryptogram Information Data",                                 EMV_TAG_CID,      NULL },
    { 0x9f2a,   "Kernel Identifier",                                           EMV_TAG_GENERIC,  NULL },
    { 0x9f2d,   "ICC PIN Encipherment Public Key Certificate",                 EMV_TAG_GENERIC,  NULL },
    { 0x9f2e,   "ICC PIN Encipherment Public Key Exponent",                    EMV_TAG_GENERIC,  NULL },
    { 0x9f2f,   "ICC PIN Encipherment Public Key Remainder",                   EMV_TAG_GENERIC,  NULL },
    { 0x9f32,   "Issuer Public Key Exponent",                                  EMV_TAG_GENERIC,  NULL },
    { 0x9f33,   "Terminal Capabilities",                                       EMV_TAG_GENERIC,  NULL },
    { 0x9f34,   "Cardholder Verification Method (CVM) Results",                EMV_TAG_GENERIC,  NULL },
    { 0x9f35,   "Terminal Type",                                               EMV_TAG_NUMERIC,  NULL },
    { 0x9f36,   "Application Transaction Counter (ATC)",                       EMV_TAG_GENERIC,  NULL },
    { 0x9f37,   "Unpredictable Number",                                        EMV_TAG_GENERIC,  NULL },
    { 0x9f38,   "Processing Options Data Object List (PDOL)",                  EMV_TAG_DOL,      NULL },
    { 0x9f39,   "Point-of-Service (POS) Entry Mode",                           EMV_TAG_NUMERIC,  NULL },
    { 0x9f3a,   "Amount, Reference Currency",                                  EMV_TAG_GENERIC,  NULL },
    { 0x9f3b,   "Application Reference Currency",                              EMV_TAG_NUMERIC,  NULL },
    { 0x9f3c,   "Transaction Reference Currency Code",                         EMV_TAG_NUMERIC,  NULL },
    { 0x9f3d,   "Transaction Reference Currency Exponent",                     EMV_TAG_NUMERIC,  NULL },
    { 0x9f40,   "Additional Terminal Capabilities",                            EMV_TAG_GENERIC,  NULL },
    { 0x9f41,   "Transaction Sequence Counter",                                EMV_TAG_NUMERIC,  NULL },
    { 0x9f42,   "Application Currency Code",                                   EMV_TAG_NUMERIC,  NULL },
    { 0x9f43,   "Application Reference Currency Exponent",                     EMV_TAG_NUMERIC,  NULL },
    { 0x9f44,   "Application Currency Exponent",                               EMV_TAG_NUMERIC,  NULL },
    { 0x9f45,   "Data Authentication Code",                                    EMV_TAG_GENERIC,  NULL },
    { 0x9f46,   "ICC Public Key Certificate",                                  EMV_TAG_GENERIC,  NULL },
    { 0x9f47,   "ICC Public Key Exponent",                                     EMV_TAG_GENERIC,  NULL },
    { 0x9f48,   "ICC Public Key Remainder",                                    EMV_TAG_GENERIC,  NULL },
    { 0x9f49,   "Dynamic Data Authentication Data Object List (DDOL)",         EMV_TAG_DOL,      NULL },
    { 0x9f4a,   "Static Data Authentication Tag List",                         EMV_TAG_GENERIC,  NULL },
    { 0x9f4b,   "Signed Dynamic Application Data",                             EMV_TAG_GENERIC,  NULL },
    { 0x9f4c,   "ICC Dynamic Number",                                          EMV_TAG_GENERIC,  NULL },
    { 0x9f4d,   "Log Entry",                                                   EMV_TAG_GENERIC,  NULL },
    { 0x9f4e,   "Merchant Name and Location",                                  EMV_TAG_STRING,   NULL },
    { 0x9f4f,   "Log Format",                                                  EMV_TAG_DOL,      NULL },

    { 0x9f50,   "Offline Accumulator Balance",                                 EMV_TAG_GENERIC,  NULL },
    { 0x9f51,   "Application Currency Code / DRDOL",                           EMV_TAG_GENERIC,  NULL },

    { 0x9f52,   "Application Default Action (ADA) / Terminal Compatibility Indicator", EMV_TAG_GENERIC,  NULL },

    { 0x9f53,   "Transaction Category Code",                                   EMV_TAG_GENERIC,  NULL },
    { 0x9f54,   "DS ODS Card",                                                 EMV_TAG_GENERIC,  NULL },

    { 0x9f55,   "Mobile Support Indicator / Issuer Authentication Flags",      EMV_TAG_GENERIC,  NULL },

    { 0x9f56,   "Issuer Authentication Indicator",                             EMV_TAG_GENERIC,  NULL },
    { 0x9f57,   "Issuer Country Code",                                         EMV_TAG_GENERIC,  NULL },
    { 0x9f58,   "Consecutive Transaction Counter Limit (CTCL)",                EMV_TAG_GENERIC,  NULL },
    { 0x9f59,   "Consecutive Transaction Counter Upper Limit (CTCUL)",         EMV_TAG_GENERIC,  NULL },
    { 0x9f5A,   "Application Program Identifier",                              EMV_TAG_GENERIC,  NULL },
    { 0x9f5b,   "Issuer Script Results",                                       EMV_TAG_GENERIC,  NULL },
    { 0x9f5c,   "Cumulative Total Transaction Amount Upper Limit (CTTAUL) / DS Requested Operator ID", EMV_TAG_GENERIC, NULL },
    { 0x9f5d,   "Application Capabilities Information",                        EMV_TAG_GENERIC,  NULL },
    { 0x9f5e,   "Data Storage Identifier",                                     EMV_TAG_GENERIC,  NULL },
    { 0x9f5f,   "DS Slot Availability",                                        EMV_TAG_GENERIC,  NULL },

    { 0x9f60,   "CVC3 (Track1)",                                               EMV_TAG_GENERIC,  NULL },
    { 0x9f61,   "CVC3 (Track2)",                                               EMV_TAG_GENERIC,  NULL },
    { 0x9f62,   "PCVC3 (Track1)",                                              EMV_TAG_GENERIC,  NULL },
    { 0x9f63,   "PUNATC (Track1)",                                             EMV_TAG_GENERIC,  NULL },
    { 0x9f64,   "NATC (Track1)",                                               EMV_TAG_GENERIC,  NULL },
    { 0x9f65,   "PCVC3 (Track2)",                                              EMV_TAG_GENERIC,  NULL },
    { 0x9f66,   "PUNATC (Track2) / Terminal Transaction Qualifiers (TTQ)",     EMV_TAG_BITMASK,  &EMV_TTQ },
    { 0x9f67,   "NATC (Track2) / MSD Offset",                                  EMV_TAG_GENERIC,  NULL },
    { 0x9f68,   "Cardholder verification method list (PayPass)",               EMV_TAG_GENERIC,  NULL },
    { 0x9f69,   "Card Authentication Related Data (UDOL)",                     EMV_TAG_DOL,      NULL },
    { 0x9f6a,   "Unpredictable Number",                                        EMV_TAG_NUMERIC,  NULL },
    { 0x9f6b,   "Track 2 Data",                                                EMV_TAG_GENERIC,  NULL },
    { 0x9f6c,   "Card Transaction Qualifiers (CTQ)",                           EMV_TAG_BITMASK,  &EMV_CTQ },
    { 0x9f6d,   "Mag-stripe Application Version Number (Reader)",              EMV_TAG_GENERIC,  NULL },
    { 0x9f6e,   "Form Factor Indicator",                                       EMV_TAG_GENERIC,  NULL },
    { 0x9f6f,   "DS Slot Management Control",                                  EMV_TAG_GENERIC,  NULL },

    { 0x9f70,   "Protected Data Envelope 1",                                   EMV_TAG_GENERIC,  NULL },
    { 0x9f71,   "Protected Data Envelope 2",                                   EMV_TAG_GENERIC,  NULL },
    { 0x9f72,   "Protected Data Envelope 3",                                   EMV_TAG_GENERIC,  NULL },
    { 0x9f73,   "Protected Data Envelope 4",                                   EMV_TAG_GENERIC,  NULL },
    { 0x9f74,   "Protected Data Envelope 5",                                   EMV_TAG_GENERIC,  NULL },
    { 0x9f75,   "Unprotected Data Envelope 1",                                 EMV_TAG_GENERIC,  NULL },
    { 0x9f76,   "Unprotected Data Envelope 2",                                 EMV_TAG_GENERIC,  NULL },
    { 0x9f77,   "Unprotected Data Envelope 3",                                 EMV_TAG_GENERIC,  NULL },
    { 0x9f78,   "Unprotected Data Envelope 4",                                 EMV_TAG_GENERIC,  NULL },
    { 0x9f79,   "Unprotected Data Envelope 5",                                 EMV_TAG_GENERIC,  NULL },
    { 0x9f7c,   "Merchant Custom Data / Customer Exclusive Data (CED)",        EMV_TAG_GENERIC,  NULL },
    { 0x9f7d,   "DS Summary 1",                                                EMV_TAG_GENERIC,  NULL },
    { 0x9f7e,   "Application Life Cycle Data",                                 EMV_TAG_GENERIC,  NULL },
    { 0x9f7f,   "DS Unpredictable Number",                                     EMV_TAG_GENERIC,  NULL },

    { 0xa5,     "File Control Information (FCI) Proprietary Template",         EMV_TAG_GENERIC,  NULL },
    { 0xbf0c,   "File Control Information (FCI) Issuer Discretionary Data",    EMV_TAG_GENERIC,  NULL },
    { 0xdf20,   "Issuer Proprietary Bitmap (IPB)",                             EMV_TAG_GENERIC,  NULL },
    { 0xdf3e,   "?",                                                           EMV_TAG_BITMASK,  NULL },
    { 0xdf4b,   "POS Cardholder Interaction Information",                      EMV_TAG_GENERIC,  NULL },
    { 0xdf60,   "VISA Log Entry",                                              EMV_TAG_GENERIC,  NULL },
    { 0xdf61,   "DS Digest H",                                                 EMV_TAG_GENERIC,  NULL },
    { 0xdf62,   "DS ODS Info",                                                 EMV_TAG_GENERIC,  NULL },
    { 0xdf63,   "DS ODS Term",                                                 EMV_TAG_GENERIC,  NULL },

    { 0xdf8104, "Balance Read Before Gen AC",                                  EMV_TAG_GENERIC,  NULL },
    { 0xdf8105, "Balance Read After Gen AC",                                   EMV_TAG_GENERIC,  NULL },
    { 0xdf8106, "Data Needed",                                                 EMV_TAG_GENERIC,  NULL },
    { 0xdf8107, "CDOL1 Related Data",                                          EMV_TAG_GENERIC,  NULL },
    { 0xdf8108, "DS AC Type",                                                  EMV_TAG_GENERIC,  NULL },
    { 0xdf8109, "DS Input (Term)",                                             EMV_TAG_GENERIC,  NULL },
    { 0xdf810a, "DS ODS Info For Reader",                                      EMV_TAG_GENERIC,  NULL },
    { 0xdf810b, "DS Summary Status",                                           EMV_TAG_GENERIC,  NULL },
    { 0xdf810c, "Kernel ID",                                                   EMV_TAG_GENERIC,  NULL },
    { 0xdf810d, "DSVN Term",                                                   EMV_TAG_GENERIC,  NULL },
    { 0xdf810e, "Post-Gen AC Put Data Status",                                 EMV_TAG_GENERIC,  NULL },
    { 0xdf810f, "Pre-Gen AC Put Data Status",                                  EMV_TAG_GENERIC,  NULL },
    { 0xdf8110, "Proceed To First Write Flag",                                 EMV_TAG_GENERIC,  NULL },
    { 0xdf8111, "PDOL Related Data",                                           EMV_TAG_GENERIC,  NULL },
    { 0xdf8112, "Tags To Read",                                                EMV_TAG_GENERIC,  NULL },
    { 0xdf8113, "DRDOL Related Data",                                          EMV_TAG_GENERIC,  NULL },
    { 0xdf8114, "Reference Control Parameter",                                 EMV_TAG_GENERIC,  NULL },
    { 0xdf8115, "Error Indication",                                            EMV_TAG_GENERIC,  NULL },
    { 0xdf8116, "User Interface Request Data",                                 EMV_TAG_GENERIC,  NULL },
    { 0xdf8117, "Card Data Input Capability",                                  EMV_TAG_GENERIC,  NULL },
    { 0xdf8118, "CVM Capability - CVM Required",                               EMV_TAG_GENERIC,  NULL },
    { 0xdf8119, "CVM Capability - No CVM Required",                            EMV_TAG_GENERIC,  NULL },
    { 0xdf811a, "Default UDOL",                                                EMV_TAG_DOL,      NULL },
    { 0xdf811b, "Kernel Configuration",                                        EMV_TAG_GENERIC,  NULL },
    { 0xdf811c, "Max Lifetime of Torn Transaction Log Record",                 EMV_TAG_GENERIC,  NULL },
    { 0xdf811d, "Max Number of Torn Transaction Log Records",                  EMV_TAG_GENERIC,  NULL },
    { 0xdf811e, "Mag-stripe CVM Capability - CVM Required",                    EMV_TAG_GENERIC,  NULL },
    { 0xdf811f, "Security Capability",                                         EMV_TAG_GENERIC,  NULL },
    { 0xdf8120, "Terminal Action Code - Default",                              EMV_TAG_GENERIC,  NULL },
    { 0xdf8121, "Terminal Action Code - Denial",                               EMV_TAG_GENERIC,  NULL },
    { 0xdf8122, "Terminal Action Code - Online",                               EMV_TAG_GENERIC,  NULL },
    { 0xdf8123, "Reader Contactless Floor Limit",                              EMV_TAG_GENERIC,  NULL },
    { 0xdf8124, "Reader Contactless Transaction Limit (No On-device CVM)",     EMV_TAG_GENERIC,  NULL },
    { 0xdf8125, "Reader Contactless Transaction Limit (On-device CVM)",        EMV_TAG_GENERIC,  NULL },
    { 0xdf8126, "Reader CVM Required Limit",                                   EMV_TAG_GENERIC,  NULL },
    { 0xdf8127, "TIME_OUT_VALUE",                                              EMV_TAG_GENERIC,  NULL },
    { 0xdf8128, "IDS Status",                                                  EMV_TAG_GENERIC,  NULL },
    { 0xdf8129, "Outcome Parameter Set",                                       EMV_TAG_GENERIC,  NULL },
    { 0xdf812a, "DD Card (Track1)",                                            EMV_TAG_GENERIC,  NULL },
    { 0xdf812b, "DD Card (Track2)",                                            EMV_TAG_GENERIC,  NULL },
    { 0xdf812c, "Mag-stripe CVM Capability - No CVM Required",                 EMV_TAG_GENERIC,  NULL },
    { 0xdf812d, "Message Hold Time",                                           EMV_TAG_GENERIC,  NULL },

    { 0xff8101, "Torn Record",                                                 EMV_TAG_GENERIC,  NULL },
    { 0xff8102, "Tags To Write Before Gen AC",                                 EMV_TAG_GENERIC,  NULL },
    { 0xff8103, "Tags To Write After Gen AC",                                  EMV_TAG_GENERIC,  NULL },
    { 0xff8104, "Data To Send",                                                EMV_TAG_GENERIC,  NULL },
    { 0xff8105, "Data Record",                                                 EMV_TAG_GENERIC,  NULL },
    { 0xff8106, "Discretionary Data",                                          EMV_TAG_GENERIC,  NULL },
};

static int emv_sort_tag(tlv_tag_t tag) {
    return (int)(tag >= 0x100 ? tag : tag << 8);
}

static int emv_tlv_compare(const void *a, const void *b) {
    const struct tlv *tlv = a;
    const struct emv_tag *tag = b;

    return emv_sort_tag(tlv->tag) - (emv_sort_tag(tag->tag));
}

static const struct emv_tag *emv_get_tag(const struct tlv *tlv) {
    const struct emv_tag *tag = bsearch(tlv, emv_tags, ARRAYLEN(emv_tags),
                                        sizeof(emv_tags[0]), emv_tlv_compare);

    return tag ? tag : &emv_tags[0];
}

static const char *bitstrings[] = {
    ".......1",
    "......1.",
    ".....1..",
    "....1...",
    "...1....",
    "..1.....",
    ".1......",
    "1.......",
};

static void emv_tag_dump_bitmask(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    const struct emv_tag_bit *bits = tag->data;
    unsigned bit, byte;

    for (byte = 1; byte <= tlv->len; byte ++) {
        unsigned char val = tlv->value[byte - 1];
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    Byte %u (%02x)", byte, val);

        for (bit = 8; bit > 0; bit--, val <<= 1) {
            if (val & 0x80) {
                PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
                PrintAndLogEx(NORMAL, "        %s - '%s'",
                              bitstrings[bit - 1],
                              (bits->bit == EMV_BIT(byte, bit)) ? bits->name : "Unknown"
                             );
            }
            if (bits->bit == EMV_BIT(byte, bit))
                bits ++;
        }
    }
}

static bool emv_bit_is_set(const struct tlv *tlv, unsigned int bit) {
    size_t byte = bit / 8;
    return byte < tlv->len && (tlv->value[byte] & (0x80 >> (bit % 8)));
}

bool emv_print_kernel3_ctq(const struct tlvdb *gpo, bool visa) {
    struct tlvdb *node = tlvdb_find(tlvdb_elm_get_children(gpo), 0x9f6c);
    if (!node)
        return true;

    const struct tlv *ctq = tlvdb_get_tlv(node);
    if (ctq->len != 2 || tlvdb_find_next(node, ctq->tag)) {
        PrintAndLogEx(FAILED, "Invalid Card Transaction Qualifiers (9F6C) in GPO");
        return false;
    }

    PrintAndLogEx(INFO, "Card Transaction Qualifiers (9F6C, GPO): %02X %02X", ctq->value[0], ctq->value[1]);
    if (ctq->value[0] == 0 && ctq->value[1] == 0)
        PrintAndLogEx(INFO, "  No CTQ flags set");
    for (const struct emv_tag_bit *bit = EMV_CTQ; bit->name; bit++) {
        if (emv_bit_is_set(ctq, bit->bit))
            PrintAndLogEx(INFO, "  %s", bit->name);
    }
    // Visa VCPS 2.2, Appendix D, assigns byte 1 bit 1. Book C-3 v2.11 reserves it.
    if (emv_bit_is_set(ctq, EMV_BIT(1, 1))) {
        if (visa)
            PrintAndLogEx(INFO, "  Not valid for contactless ATM transactions");
        else
            PrintAndLogEx(WARNING, "  Reserved CTQ bit set (byte 1, bit 1)");
    }
    if (ctq->value[1] & 0x3f)
        PrintAndLogEx(WARNING, "  Reserved CTQ bits set (byte 2, mask %02X)", ctq->value[1] & 0x3f);
    return true;
}

void emv_print_aip(const struct tlv *aip, emv_context_t context) {
    const char *profile = "";
    if (context == EMV_CONTEXT_CONTACT)
        profile = " (contact)";
    else if (context == EMV_CONTEXT_KERNEL_2)
        profile = " (Kernel 2)";
    else if (context == EMV_CONTEXT_KERNEL_3)
        profile = " (Kernel 3)";
    PrintAndLogEx(INFO, "AIP (82): %02X %02X%s", aip->value[0], aip->value[1], profile);

    // Book C-3 v2.11, Annex A.2 and Annex C.
    if (context == EMV_CONTEXT_KERNEL_3) {
        if (emv_bit_is_set(aip, EMV_BIT(1, 6)))
            PrintAndLogEx(INFO, "  DDA supported (used by fDDA)");
        if (emv_bit_is_set(aip, EMV_BIT(2, 8)))
            PrintAndLogEx(INFO, "  Legacy mag-stripe mode supported");
        if (emv_bit_is_set(aip, EMV_BIT(2, 7)))
            PrintAndLogEx(INFO, "  Mobile phone");
        if (emv_bit_is_set(aip, EMV_BIT(2, 6)))
            PrintAndLogEx(INFO, "  Contactless transaction");
        return;
    }
    if (context != EMV_CONTEXT_CONTACT && context != EMV_CONTEXT_KERNEL_2)
        return;

    // Book 3 v4.4, Annex C1 and Book C-2 v2.8, Annex A.1.16.
    // https://www.emvco.com/emvco-website-search/?post_id=91725&type=specifications
    if (context == EMV_CONTEXT_CONTACT && emv_bit_is_set(aip, EMV_BIT(1, 8)))
        PrintAndLogEx(INFO, "  XDA supported");

    for (const struct emv_tag_bit *bit = EMV_AIP; bit->name; bit++) {
        if (!emv_bit_is_set(aip, bit->bit))
            continue;
        if (bit->bit == EMV_BIT(1, 2)) {
            if (context == EMV_CONTEXT_KERNEL_2)
                PrintAndLogEx(INFO, "  On-device cardholder verification supported");
        } else if (bit->bit < EMV_BIT(2, 8)) {
            PrintAndLogEx(INFO, "  %s", bit->name);
        }
    }
    if (context == EMV_CONTEXT_KERNEL_2) {
        if (emv_bit_is_set(aip, EMV_BIT(2, 8)))
            PrintAndLogEx(INFO, "  EMV mode supported");
        if (emv_bit_is_set(aip, EMV_BIT(2, 1)))
            PrintAndLogEx(INFO, "  Relay resistance protocol supported");
    }
}

static void emv_tag_dump_dol(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    const unsigned char *buf = tlv->value;
    size_t left = tlv->len;

    while (left) {
        struct tlv doltlv;
        const struct emv_tag *doltag;

        if (!dol_read_entry(&buf, &left, &doltlv)) {
            PrintAndLogEx(INFO, "%*sInvalid data object list", level * 4, " ");
            break;
        }

        doltag = emv_get_tag(&doltlv);

        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    Tag %4x len %02zx ('%s')", doltlv.tag, doltlv.len, doltag->name);
    }
}

static void emv_tag_dump_string(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    PrintAndLogEx(NORMAL, "    String value '" _YELLOW_("%s")"'", sprint_hex_inrow(tlv->value, tlv->len));
}

static void emv_tag_dump_numeric(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
    PrintAndLogEx(NORMAL, "    Numeric value " _YELLOW_("%lu"), tlv_value_numeric(tlv, 0, tlv->len * 2));
}

static void emv_tag_dump_yymmdd(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
    PrintAndLogEx(NORMAL, "    Date: " _YELLOW_("20%02lu.%lu.%lu"),
                  tlv_value_numeric(tlv, 0, 2),
                  tlv_value_numeric(tlv, 2, 4),
                  tlv_value_numeric(tlv, 4, 6)
                 );
}

// https://github.com/binaryfoo/emv-bertlv/blob/master/src/main/resources/fields/visa-cvr.txt
static void emv_tag_dump_cvr(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    if (tlv == NULL || tlv->len < 1) {
        PrintAndLogEx(INFO, "%*s    INVALID length!", (level * 4), " ");
        return;
    }

    if (tlv->len != 5 && tlv->len != tlv->value[0] + 1) {
        PrintAndLogEx(INFO, "%*s    INVALID length!", (level * 4), " ");
        return;
    }

    if (tlv->len >= 2) {
        // AC1
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        if ((tlv->value[1] & 0xC0) == 0x00) PrintAndLogEx(NORMAL, "    AC1: AAC (Transaction declined)");
        if ((tlv->value[1] & 0xC0) == 0x40) PrintAndLogEx(NORMAL, "    AC1: TC (Transaction approved)");
        if ((tlv->value[1] & 0xC0) == 0x80) PrintAndLogEx(NORMAL, "    AC1: ARQC (Online authorisation requested)");
        if ((tlv->value[1] & 0xC0) == 0xC0) PrintAndLogEx(NORMAL, "    AC1: RFU");
        // AC2
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        if ((tlv->value[1] & 0x30) == 0x00) PrintAndLogEx(NORMAL, "    AC2: AAC (Transaction declined)");
        if ((tlv->value[1] & 0x30) == 0x10) PrintAndLogEx(NORMAL, "    AC2: TC (Transaction approved)");
        if ((tlv->value[1] & 0x30) == 0x20) PrintAndLogEx(NORMAL, "    AC2: not requested (ARQC)");
        if ((tlv->value[1] & 0x30) == 0x30) PrintAndLogEx(NORMAL, "    AC2: RFU");
    }
    if (tlv->len >= 3 && (tlv->value[2] >> 4)) {
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    PIN try: %x", tlv->value[2] >> 4);
    }
    if (tlv->len >= 3 && (tlv->value[2] & 0x40)) {
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    PIN try exceeded");
    }
    if (tlv->len >= 4 && (tlv->value[3] >> 4)) {
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    Issuer script counter: %x", tlv->value[3] >> 4);
    }
    if (tlv->len >= 4 && (tlv->value[3] & 0x0F)) {
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    Issuer discretionary bits: %x", tlv->value[3] & 0x0F);
    }
    if (tlv->len >= 5 && (tlv->value[4] >> 4)) {
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    Successfully processed issuer script commands: %x", tlv->value[4] >> 4);
    }
    if (tlv->len >= 5 && (tlv->value[4] & 0x02)) {
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    CDCVM OK");
    }

    // mask 0F 0F F0 0F
    uint8_t data[20] = {0};
    memcpy(data, &tlv->value[1], tlv->len - 1);
    data[0] &= 0x0F;
    data[1] &= 0x0F;
    data[2] &= 0xF0;
    data[3] &= 0x0F;
    const struct tlv bit_tlv = {
        .tag = tlv->tag,
        .len = tlv->len - 1,
        .value = data,
    };
    const struct emv_tag bit_tag = {
        .tag = tag->tag,
        .name = tag->name,
        .type = EMV_TAG_BITMASK,
        .data = EMV_CVR,
    };

    if (data[0] || data[1] || data[2] || data[3])
        emv_tag_dump_bitmask(&bit_tlv, &bit_tag, level);
}

// EMV Book 3
static void emv_tag_dump_cid(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    if (tlv == NULL || tlv->len < 1) {
        PrintAndLogEx(INFO, "%*s    INVALID!", (level * 4), " ");
        return;
    }

    PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");

    if ((tlv->value[0] & EMVAC_AC_MASK) == EMVAC_AAC)
        PrintAndLogEx(NORMAL, "    AC1: AAC (Transaction declined)");
    if ((tlv->value[0] & EMVAC_AC_MASK) == EMVAC_TC)
        PrintAndLogEx(NORMAL, "    AC1: TC (Transaction approved)");
    if ((tlv->value[0] & EMVAC_AC_MASK) == EMVAC_ARQC)
        PrintAndLogEx(NORMAL, "    AC1: ARQC (Online authorisation requested)");
    if ((tlv->value[0] & EMVAC_AC_MASK) == EMVAC_AC_MASK)
        PrintAndLogEx(NORMAL, "    AC1: RFU");

    if (tlv->value[0] & EMVCID_ADVICE) {
        PrintAndLogEx(NORMAL, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    Advice required!");
    }

    if (tlv->value[0] & EMVCID_REASON_MASK) {
        PrintAndLogEx(NORMAL, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "    Reason/advice/referral code: " NOLF);
        switch ((tlv->value[0] & EMVCID_REASON_MASK)) {
            case 0:
                PrintAndLogEx(NORMAL, "No information given");
                break;
            case 1:
                PrintAndLogEx(NORMAL, "Service not allowed");
                break;
            case 2:
                PrintAndLogEx(NORMAL, "PIN Try Limit exceeded");
                break;
            case 3:
                PrintAndLogEx(NORMAL, "Issuer authentication failed");
                break;
            default:
                PrintAndLogEx(NORMAL, "    RFU: %2x", (tlv->value[0] & EMVCID_REASON_MASK));
                break;
        }
    }
}

static bool emv_print_usage_fields(const struct tlv *usage, int level, bool kernel3) {
    if (usage->len != 2) {
        PrintAndLogEx(FAILED, "Invalid Application Usage Control (9F07)");
        return false;
    }

    int indent = level * 4 + 2;
    PrintAndLogEx(INFO, "%*s%-8s  %-8s  %s", indent, "", "Use", "Domestic", "International");
    // Book C-3, Annex A.2: goods and services bits are unused by Kernel 3.
    for (size_t i = 0; i < ARRAYLEN(EMV_AUC); i++) {
        if (kernel3 && !EMV_AUC[i].kernel3)
            continue;
        PrintAndLogEx(INFO, "%*s%-8s  %-8s  %s", indent, "", EMV_AUC[i].name,
                      emv_bit_is_set(usage, EMV_AUC[i].domestic) ? "Yes" : "No",
                      emv_bit_is_set(usage, EMV_AUC[i].international) ? "Yes" : "No");
    }
    const char *atm = emv_bit_is_set(usage, EMV_AUC_ATM) ? "Yes" : "No";
    if (kernel3)
        PrintAndLogEx(INFO, "%*sContact chip ATMs: %s", indent, "", atm);
    else
        PrintAndLogEx(INFO, "%*sATMs: %s   Other terminals: %s", indent, "", atm,
                      emv_bit_is_set(usage, EMV_AUC_OTHER_TERMINAL) ? "Yes" : "No");
    return true;
}

bool emv_print_application_usage(const struct tlv *usage, emv_context_t context) {
    if (context == EMV_CONTEXT_UNKNOWN && usage->len == 2) {
        PrintAndLogEx(INFO, "Application usage (9F07): %02X %02X (kernel unknown)", usage->value[0], usage->value[1]);
        return true;
    }
    bool kernel3 = context == EMV_CONTEXT_KERNEL_3;
    PrintAndLogEx(INFO, "Application usage (9F07%s)", kernel3 ? ", Kernel 3" : "");
    return emv_print_usage_fields(usage, 0, kernel3);
}

// Book 3 v4.4, Annex C3, Tables 43 and 44.
// https://www.emvco.com/specifications/book-3-application-specification-2/
static const char *const EMV_CVM_METHODS[] = {
    [0x00] = "Fail CVM processing",
    [0x01] = "Offline plaintext PIN",
    [0x02] = "Online enciphered PIN",
    [0x03] = "Offline plaintext PIN and signature",
    [0x04] = "Offline enciphered PIN",
    [0x05] = "Offline enciphered PIN and signature",
    [0x06] = "Offline facial biometric",
    [0x07] = "Online facial biometric",
    [0x08] = "Offline finger biometric",
    [0x09] = "Online finger biometric",
    [0x0a] = "Offline palm biometric",
    [0x0b] = "Online palm biometric",
    [0x0c] = "Offline iris biometric",
    [0x0d] = "Online iris biometric",
    [0x0e] = "Offline voice biometric",
    [0x0f] = "Online voice biometric",
    [0x1e] = "Signature",
    [0x1f] = "No CVM required",
};

static const char *const EMV_CVM_CONDITIONS[] = {
    [0x00] = "Always",
    [0x01] = "Unattended cash",
    [0x02] = "Other than unattended cash, manual cash or cashback",
    [0x03] = "Terminal supports the method",
    [0x04] = "Manual cash",
    [0x05] = "Purchase with cashback",
    [0x06] = "Below X in the application currency",
    [0x07] = "Above X in the application currency",
    [0x08] = "Below Y in the application currency",
    [0x09] = "Above Y in the application currency",
};

#define EMV_CVM_AMOUNTS_LEN 8
#define EMV_CVM_RULE_LEN 2
#define EMV_CVM_METHOD_MASK 0x3f
#define EMV_CVM_TRY_NEXT 0x40
#define EMV_CVM_RESERVED 0x80

bool emv_print_cvm_list(const struct tlv *cvm, int level) {
    int indent = level * 4 + 2;
    if (cvm->len < EMV_CVM_AMOUNTS_LEN || (cvm->len - EMV_CVM_AMOUNTS_LEN) % EMV_CVM_RULE_LEN) {
        PrintAndLogEx(FAILED, "%*sInvalid cardholder verification list", indent, "");
        return false;
    }
    if (cvm->len == EMV_CVM_AMOUNTS_LEN) {
        PrintAndLogEx(INFO, "%*sNo rules listed", indent, "");
        return true;
    }

    const uint8_t *rules = cvm->value + EMV_CVM_AMOUNTS_LEN;
    size_t rule_count = (cvm->len - EMV_CVM_AMOUNTS_LEN) / EMV_CVM_RULE_LEN;
    char range[48];
    char divider[sizeof(range)];
    int range_width = snprintf(range, sizeof(range), "%zu-%zu", rule_count, rule_count);
    memset(divider, '-', range_width + 1);
    divider[range_width + 1] = '\0';
    PrintAndLogEx(INFO, "%*s%*s | Code  | Method                               | On failure",
                  indent, "", range_width, "#");
    PrintAndLogEx(INFO, "%*s%s+-------+--------------------------------------+-----------",
                  indent, "", divider);

    bool shows_amount = false;
    bool valid = true;
    for (size_t first = 0, last; first < rule_count; first = last + 1) {
        const uint8_t *rule = rules + first * EMV_CVM_RULE_LEN;
        last = first;
        while (last + 1 < rule_count &&
                memcmp(rule, rules + (last + 1) * EMV_CVM_RULE_LEN, EMV_CVM_RULE_LEN) == 0)
            last++;
        if (last == first)
            snprintf(range, sizeof(range), "%zu", first + 1);
        else
            snprintf(range, sizeof(range), "%zu-%zu", first + 1, last + 1);

        uint8_t method_byte = rule[0];
        uint8_t method = method_byte & EMV_CVM_METHOD_MASK;
        uint8_t condition = rule[1];
        if ((method_byte & EMV_CVM_RESERVED) || method == EMV_CVM_METHOD_MASK) {
            PrintAndLogEx(WARNING, "%*s%s. Invalid rule encoding (%02X %02X)", indent, "", range, method_byte, condition);
            valid = false;
            continue;
        }
        const char *method_name = method < ARRAYLEN(EMV_CVM_METHODS) ? EMV_CVM_METHODS[method] : NULL;
        const char *condition_name;
        if (condition < ARRAYLEN(EMV_CVM_CONDITIONS))
            condition_name = EMV_CVM_CONDITIONS[condition];
        else if (condition < 0x80)
            condition_name = "Reserved by EMV";
        else
            condition_name = "Payment-system-specific";
        if (condition >= 0x06 && condition <= 0x09)
            shows_amount = true;

        // Book 3 v4.4, section 10.5: Fail CVM processing always stops verification.
        const char *on_failure = method && (method_byte & EMV_CVM_TRY_NEXT) ? "Next rule" : "Stop";
        PrintAndLogEx(INFO, "%*s%*s | " _YELLOW_("%02X %02X") " | %-36s | %s",
                      indent, "", range_width, range, method_byte, condition,
                      method_name ? method_name : "Unrecognised method", on_failure);
        PrintAndLogEx(INFO, "%*sWhen: %s", indent + range_width + 11, "", condition_name);
    }
    if (shows_amount) {
        PrintAndLogEx(INFO, "%*sAmount thresholds (encoded): X=%u, Y=%u", indent, "",
                      MemBeToUint4byte(cvm->value), MemBeToUint4byte(cvm->value + 4));
    }
    return valid;
}

void emv_print_registered_data(const struct tlv *data, const char *source) {
    if (!data || !data->len)
        return;

    // Book B v2.12, 3.3.1.2: a bad length invalidates the whole 9F0A instance.
    for (size_t i = 0; i < data->len;) {
        if (data->len - i < 3 || data->value[i + 2] > data->len - i - 3) {
            PrintAndLogEx(WARNING, "Ignoring malformed registered data (9F0A, %s)", source);
            return;
        }
        i += 3 + data->value[i + 2];
    }

    PrintAndLogEx(INFO, "Registered data (9F0A, %s)", source);
    for (size_t i = 0; i < data->len;) {
        uint16_t id = MemBeToUint2byte(data->value + i);
        size_t len = data->value[i + 2];
        const uint8_t *value = data->value + i + 3;
        // Cards Standardisation Volume, Book 2 v7.5, 3.2: EEA product identification.
        static const char *const products[] = {NULL, "Debit", "Credit", "Commercial", "Prepaid"};
        if (id == 1 && len >= 1 && len <= 5 && value[0] > 0 && value[0] < ARRAYLEN(products) &&
                !memcmp(value + 1, (const uint8_t[4]) {0}, len - 1))
            PrintAndLogEx(INFO, "  %04X  EEA product: " _YELLOW_("%s"), id, products[value[0]]);
        else
            PrintAndLogEx(INFO, "  %04X  %s", id, len ? sprint_hex_inrow(value, len) : "(empty)");
        i += 3 + len;
    }
}

static void emv_tag_dump_afl(const struct tlv *tlv, const struct emv_tag *tag, int level) {
    if (tlv->len < 4 || tlv->len % 4) {
        PrintAndLogEx(INFO, "%*s    INVALID!", (level * 4), " ");
        return;
    }

    for (int i = 0; i < tlv->len / 4; i++) {
        PrintAndLogEx(INFO, "%*s" NOLF, (level * 4), " ");
        PrintAndLogEx(NORMAL, "SFI[%02x] start:%02x end:%02x offline:%02x", tlv->value[i * 4 + 0] >> 3, tlv->value[i * 4 + 1], tlv->value[i * 4 + 2], tlv->value[i * 4 + 3]);
    }
}

static void emv_print_tag_table_header(void) {
    PrintAndLogEx(INFO, "  Tag    | Bytes | Data object");
    PrintAndLogEx(INFO, "  -------+-------+------------------------------");
}

static void emv_print_tag_table_row(const struct tlv *tlv, const char *name) {
    PrintAndLogEx(INFO, "  " _YELLOW_("%-6X") " | %5zu | %s", tlv->tag, tlv->len, name);
}

static const char *emv_dol_tag_name(tlv_tag_t list, const struct tlv *entry, emv_context_t context) {
    // Book C-2 v2.6, Annex A.1.61 and A.1.104.
    if (context == EMV_CONTEXT_KERNEL_2) {
        if (list == EMV_PDOL && entry->tag == 0x9f5c)
            return "DS Requested Operator ID";
        if (list == EMV_CDOL1 && entry->tag == 0x9f7c)
            return "Merchant Custom Data";
    }
    // Book C-3, Annex A: Terminal Transaction Qualifiers.
    if (context == EMV_CONTEXT_KERNEL_3 && list == EMV_PDOL && entry->tag == 0x9f66)
        return "Terminal Transaction Qualifiers (TTQ)";

    return emv_get_tag_name(entry);
}

void emv_print_dol_table(const struct tlv *dol, emv_context_t context) {
    emv_print_tag_table_header();
    const uint8_t *data = dol->value;
    size_t len = dol->len;
    struct tlv entry;
    while (len && dol_read_entry(&data, &len, &entry))
        emv_print_tag_table_row(&entry, emv_dol_tag_name(dol->tag, &entry, context));
}

static const char *emv_tag_map_name(const struct tlv *tlv, emv_context_t context) {
    // Book C-2 v2.6 and Book C-3 v2.11, Annex A.
    static const struct {
        tlv_tag_t tag;
        const char *kernel2;
        const char *kernel3;
        const char *generic;
    } names[] = {
        { 0x9f51, "DRDOL", NULL, NULL },
        { 0x9f5b, "DSDOL", "Issuer Script Results", "Issuer Script Results / DSDOL" },
        { 0x9f5c, "DS Requested Operator ID", NULL, NULL },
        {
            0x9f5d, "Application Capabilities Information", "Available Offline Spending Amount (AOSA)",
            "Application Capabilities Information / Available Offline Spending Amount (AOSA)"
        },
        { 0x9f66, "PUNATC (Track2)", "Terminal Transaction Qualifiers (TTQ)", NULL },
        { 0x9f67, "NATC (Track2)", NULL, NULL },
        {
            0x9f69, "Unpredictable Number Data Object List (UDOL)", "Card Authentication Related Data",
            "Card Authentication Related Data / UDOL"
        },
        {
            // Mastercard PayPass M/Chip 4, Table 2.16.
            0x9f6c, "Mag-stripe Application Version Number (Card)", "Card Transaction Qualifiers (CTQ)",
            "Card Transaction Qualifiers / Mag-stripe Application Version Number (Card)"
        },
        { 0x9f6e, "Third Party Data", "Form Factor Indicator", "Form Factor Indicator / Third Party Data" },
        { 0x9f7c, "Merchant Custom Data", "Customer Exclusive Data (CED)", NULL },
        { 0x9f7e, "Mobile Support Indicator", NULL, "Application Life Cycle Data / Mobile Support Indicator" },
    };

    for (size_t i = 0; i < ARRAYLEN(names); i++) {
        if (tlv->tag != names[i].tag)
            continue;
        if (context == EMV_CONTEXT_KERNEL_2 && names[i].kernel2)
            return names[i].kernel2;
        if (context == EMV_CONTEXT_KERNEL_3 && names[i].kernel3)
            return names[i].kernel3;
        if (names[i].generic)
            return names[i].generic;
        break;
    }
    return emv_get_tag_name(tlv);
}

static void emv_print_tag_row(void *data, const struct tlv *tlv, int level, bool is_leaf) {
    const emv_context_t *context = data;
    (void)level;
    if (is_leaf && !tlv_is_constructed(tlv))
        emv_print_tag_table_row(tlv, emv_tag_map_name(tlv, *context));
}

void emv_print_tag_map(const char *source, const struct tlvdb *response, emv_context_t context) {
    PrintAndLogEx(INFO, "--- " _CYAN_("%s tags"), source);
    emv_print_tag_table_header();
    const struct tlv *root = tlvdb_get_tlv(response);
    if (root && root->tag == 0x80 && tlvdb_elm_get_next(response)) {
        emv_print_tag_table_row(root, emv_get_tag_name(root));
        PrintAndLogEx(INFO, "  Decoded from template 80");
        response = tlvdb_elm_get_next(response);
    }
    tlvdb_visit(response, emv_print_tag_row, &context, 0);
}

bool emv_tag_dump(const struct tlv *tlv, int level) {
    if (tlv == NULL) {
        PrintAndLogEx(WARNING, "tlv is NULL");
        return false;
    }

    const struct emv_tag *tag = emv_get_tag(tlv);

    PrintAndLogEx(INFO, "%*s--%2x[%02zx] '%s':" NOLF, (level * 4), " ", tlv->tag, tlv->len, tag->name);

    switch (tag->type) {
        case EMV_TAG_GENERIC:
        case EMV_TAG_COMPRESSED_NUMERIC:
            PrintAndLogEx(NORMAL, "");
            break;
        case EMV_TAG_BITMASK:
            PrintAndLogEx(NORMAL, "");
            emv_tag_dump_bitmask(tlv, tag, level);
            break;
        case EMV_TAG_DOL:
            PrintAndLogEx(NORMAL, "");
            emv_tag_dump_dol(tlv, tag, level);
            break;
        case EMV_TAG_CVM_LIST:
            PrintAndLogEx(NORMAL, "");
            return emv_print_cvm_list(tlv, level);
        case EMV_TAG_AUC:
            PrintAndLogEx(NORMAL, "");
            return emv_print_usage_fields(tlv, level, false);
        case EMV_TAG_AFL:
            PrintAndLogEx(NORMAL, "");
            emv_tag_dump_afl(tlv, tag, level);
            break;
        case EMV_TAG_STRING:
            emv_tag_dump_string(tlv, tag, level);
            break;
        case EMV_TAG_NUMERIC:
            PrintAndLogEx(NORMAL, "");
            emv_tag_dump_numeric(tlv, tag, level);
            break;
        case EMV_TAG_YYMMDD:
            PrintAndLogEx(NORMAL, "");
            emv_tag_dump_yymmdd(tlv, tag, level);
            break;
        case EMV_TAG_CVR:
            PrintAndLogEx(NORMAL, "");
            emv_tag_dump_cvr(tlv, tag, level);
            break;
        case EMV_TAG_CID:
            PrintAndLogEx(NORMAL, "");
            emv_tag_dump_cid(tlv, tag, level);
            break;
    };

    return true;
}

// Book 3 v4.4, Annex A defines the data formats used by DOL padding.
emv_data_format_t emv_get_data_format(const struct tlv *tlv) {
    enum emv_tag_t type = emv_get_tag(tlv)->type;
    if (type == EMV_TAG_NUMERIC || type == EMV_TAG_YYMMDD)
        return EMV_DATA_NUMERIC;
    if (type == EMV_TAG_COMPRESSED_NUMERIC)
        return EMV_DATA_COMPRESSED_NUMERIC;
    return EMV_DATA_OTHER;
}

const char *emv_get_tag_name(const struct tlv *tlv) {
    static const char *defstr = "";

    if (!tlv)
        return defstr;

    const struct emv_tag *tag = emv_get_tag(tlv);
    if (tag)
        return tag->name;

    return defstr;
}
