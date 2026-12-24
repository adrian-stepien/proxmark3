# EMV commands
<a id="top"></a>

Start with `emv reader --summary` for a quick read. Use `emv pse --summary` to see what the card advertises or `emv search -s` to try the applications in the client’s list.

## Table of Contents

- [Read a card](#read-a-card)
- [Find applications](#find-applications)
- [Inspect an application](#inspect-an-application)
- [Troubleshooting](#troubleshooting)
- [Commands](#commands)
- [EMV kernels](#emv-kernels)
- [Useful links](#useful-links)

### Read a card

Place a contactless card on the HF antenna. At the Proxmark3 prompt, run `emv reader --summary`.

```text
[+] Selected application: A0000000041010 - MASTERCARD
[=] Processing options: template 77
[+] Application records read: 3
```

The summary reads the same records as `emv reader`. It shows the selected application identifier (AID), the label if available, the response template for GET PROCESSING OPTIONS (GPO) and the number of records read. The reader prefers the label from SELECT and falls back to the directory label.

Some applications return their data in GPO and omit the Application File Locator (AFL). A successful read can therefore end with these lines.

```text
[+] Application data received in GPO
[=] No separate records advertised
```

- For continuous reading, run `emv reader -@ --summary`. Press Enter to stop.
- For an inserted card, use `emv reader --wired --details` with a supported smartcard interface. The default is T=0 (`--t0`). Use `-w --t1` for a T=1 card.

**Before sharing output**, check for personal data. Plain reads, verbose output and APDU traces can include card numbers, names and track data. `--details` can also show the cardholder’s name. Use `--summary` or `--tags` on its own for a shorter report without those values.

### Find applications

| Command | What it does |
| --- | --- |
| `emv pse --summary` | Lists the AIDs, labels, priorities and kernel IDs advertised in the contactless directory (PPSE), when available. |
| `emv pse -s` | Selects the PPSE by default and shows the response status. Add `-t` to decode the tag, length and value (TLV) fields. |
| `emv pse -s1` | Selects the PSE directory. The summary option only works with PPSE. |
| `emv search -s` | Tries the AIDs in the client’s list and shows the applications that accept SELECT. Add `-t` to decode their responses. |

`emv reader` and `emv pse --summary` activate the card automatically. For plain `emv pse` and `emv search`, use `-s` to start a fresh contactless session. Without `-s`, these commands expect the field to be active. Use `-k` to keep it on for the next command.

A directory entry alone does not guarantee that SELECT will succeed. To check a specific application, use its full AID and stop before GPO.

```text
emv reader --aid A0000000041010 --select-only
```

During automatic contactless selection, the reader tries PPSE applications in priority order. If none can be selected, it can fall back to PSE. When PSE succeeds after a PPSE application rejected SELECT, the warning shows both AIDs and the rejection status. Check the selected AID if two applications share a label.

For registered data (9F0A), `emv pse --summary` decodes the directory entry and `emv reader --details` decodes the application SELECT response. These values can differ. Registered ID 0001 carries the EEA product category. [EMV Book B, §§3.3.1–3.3.3](https://www.emvco.com/specifications/book-b-entry-point-12/) · [Cards Standardisation Volume, Book 2, §3.2](https://www.europeanpaymentscouncil.eu/sites/default/files/KB/files/EPC020-08%20Book%202%20-%20Functional%20Requirements%20-%20SCS%20Volume%20v7.5.pdf#page=16)

### Inspect an application

These sample outputs show only the relevant lines. The fields and values depend on the card.

#### Application details

`emv reader --details` shows application settings, dates, capabilities, verification rules, record ranges and the data lists requested by the application. Add `--select-only` to inspect just the SELECT response.

```text
[=] --- Application
[=] Label.......... Mastercard
[=] Languages...... en
[=] Issuer country. 826
[=] Currency....... Pound Sterling (826)
```

After reading the application records, the reader requests any missing counters with GET DATA. A card may return some, all or none of these counters.

```text
[=] Application transaction counter (9F36): 51
[=] Last online ATC (9F13): 18
[=] Offline PIN tries remaining (9F17): 3
```

The PIN try counter shows how many offline PIN attempts remain. It does not predict how many payments can be made without a PIN. The cardholder verification method (CVM) table shows the rules supplied by the card. A range such as `4-8` groups identical consecutive rules. The terminal and issuer also influence whether a payment requires verification. [EMV Book 3, §§10.2, 10.5 and 10.6.3](https://www.emvco.com/specifications/book-3-application-specification-2/)

#### Tag names and lengths

`emv reader --tags` groups fields by SELECT, GPO and individual records. It omits raw field values. For GPO template 80, the reader separates the encoded response from the Application Interchange Profile (AIP) and AFL it decoded.

```text
[=] --- GPO tags
[=]   Tag    | Bytes | Data object
[=]   -------+-------+------------------------------
[=]   80     |     6 | Response Message Template Format 1
[=]   Decoded from template 80
[=]   82     |     2 | Application Interchange Profile
[=]   94     |     4 | Application File Locator (AFL)
```

#### Transaction log format

`emv reader --log-format` checks the log entry (9F4D) in SELECT. If present, it requests the log format (9F4F) and stops before GPO without reading any transactions. Add `--details` to include the SELECT fields.

```text
[=] --- Transaction log format
[=] SFI......... 11
[=] Capacity.... 10 entries
[=] Entry size.. 5 bytes
[=]   Tag    | Bytes | Data object
[=]   -------+-------+------------------------------
[=]   9A     |     3 | Transaction Date
[=]   5F2A   |     2 | Transaction Currency Code
```

Capacity is the number of log slots. It does not tell you how many are occupied. The AFL lists application records separately. If SELECT advertises no log, the command reports that and succeeds. The command returns an error if the card rejects the request or returns a malformed layout. [EMV Book 3, Annex D](https://www.emvco.com/specifications/book-3-application-specification-2/)

#### Tracing and verbose output

- `-a` (`--apdu`) prints raw APDU requests and responses, even with `--summary`.
- `-v` (`--verbose`) prints APDUs, requests counters before GPO and tries to read the transaction log when advertised. It checks each record against the log format (9F4F), reports short records by number and skips them. It also separates Track 1 and Track 2 fields and labels issuer-defined data as discretionary. [EMV Book 3, Annex A](https://www.emvco.com/specifications/book-3-application-specification-2/)
- `-v` cannot be combined with `--summary`, `--details`, `--tags` or `--log-format`. Use `-a` to trace a report.
- `--select-only` stops before the log layout request, so it cannot be combined with `--log-format`.

### Troubleshooting

| Message or status | What it means |
| --- | --- |
| `Field currently inactive, cannot send an APDU` | Use `-s` on the command you want to run, or use `-k` on the preceding command to keep the field active. |
| `6A81` at SELECT | The card returned “Function not supported” for that selection. Check which AID failed and whether the reader selected another application. |
| `6985` at GPO | The application returned “Conditions of use not satisfied”. SELECT succeeded, but the application rejected the processing request. The status alone does not identify the reason. |
| `Application search stopped without a status word` | The client did not receive a status word. Keep the card on the antenna and repeat the search. |
| `Read stopped at SFI … record …` | The reader could not read an advertised record. The short file identifier (SFI) and record number locate the failure. |

If GPO or a record contains a malformed date, country code, currency code or counter, `--details` identifies the response that supplied the field.

### Commands
<a id="all-commands"></a>
^[Top](#top)

Run `emv help` to see the commands available with the connected hardware. Offline, the menu shows only commands that work without a reader. You can still use `emv <command> -h` for help, for example `emv reader -h`.

- `emv test` runs the offline self-tests. Use `emv test -l` for the longer suite.
- `emv scan` saves a card scan to JSON. It stops before writing the file if an advertised record is missing or a response cannot be exported. EMV padding is accepted. This also applies to `--extract` and `--merge`.
- `emv roca` checks public keys for ROCA.
- `emv exec -h` describes transaction options.

<a id="emv-implemented-parts"></a>
<a id="working-parts-of-qvsdc"></a>

#### Reader and transaction support

`emv reader` selects an application, supplies the fields requested in the card’s Processing Options Data Object List (PDOL), sends GPO and reads the advertised records. The individual commands include `emv select`, `emv gpo` and `emv readrec`.

The transaction commands also support offline data authentication (SDA, DDA and CDA), including fast DDA when the card supplies signed data in GPO. The client can format the Card Risk Management Data Object Lists (CDOL1 and CDOL2) and request the first application cryptogram. These steps are separate from `emv reader`.

<a id="not-implemented-parts-of-emv"></a>

The EMV transaction flow does not perform PIN verification, online issuer authorisation, external authentication, a second GENERATE AC or issuer script processing.

### EMV kernels
<a id="visar-transactions"></a>
<a id="mastercardr-transactions"></a>
^[Top](#top)

A kernel defines how a terminal processes a contactless application. The reader uses the PPSE entry to choose field names and interpret the card’s capabilities. It recognises Kernel 2 (Mastercard) and Kernel 3 (Visa). If the kernel ID is absent or zero, the reader checks the AID. For other advertised kernels, the reader shows the kernel ID and uses generic field names.

- For Visa Kernel 3, `--details` decodes the AIP and the Card Transaction Qualifiers (CTQ, 9F6C) returned in GPO.
- For Mastercard Kernel 2, `--details` uses the data list to distinguish fields such as DS Requested Operator ID (9F5C) in the PDOL and Merchant Custom Data (9F7C) in CDOL1.

#### GPO retries

The client’s transaction profiles include qVSDC for contactless Visa and M/Chip for Mastercard. VSDC is the Visa contact profile. MSD is a legacy magnetic stripe profile.

For Visa Kernel 3 the reader tries qVSDC first. During automatic selection, a GPO rejection with `6985` moves on to the next eligible application, if any. With `--aid`, the reader stays on the requested application and can try MSD and VSDC after rejections.

When a contactless `--aid` read needs directory data, the reader retries the PPSE lookup once on a timeout, a card exchange error or a short response (error 200). If it cannot identify the kernel, it reports this and uses the legacy order (MSD, VSDC, qVSDC). It only retries different profiles when the card requests Terminal Transaction Qualifiers (TTQ, 9F66). Otherwise the requests would be identical.

### Useful links
^[Top](#top)

EMVCo specifications used by the reader

- [Book 1](https://www.emvco.com/specifications/book-1-application-independent-icc-to-terminal-interface-requirements-2/) covers the contact interface and application selection.
- [Book 2](https://www.emvco.com/specifications/book-2-security-and-key-management-2/) covers certificate and offline authentication checks.
- [Book 3](https://www.emvco.com/specifications/book-3-application-specification-2/) covers the application commands, data elements, and encoding.
- [Contactless Book B](https://www.emvco.com/specifications/book-b-entry-point-12/) covers entry point and application selection for contactless.

Other references

- [OpenSCDP EMV tutorial](http://www.openscdp.org/scripts/emv/index.html)
- [Ruby PBOC library](https://code.google.com/p/ruby-pboc2-lib/source/browse/trunk/lib/pboc.rb)
- [C++ EMV library](https://github.com/ntufar/EMV/tree/master/EMV_Library)
- [C EMV tools](https://github.com/lumag/emv-tools)
- [EMV data tables](https://github.com/binaryfoo/emv-bertlv/tree/master/src/main/resources)
