# Internet-Draft status

[Revision **-03**](https://datatracker.ietf.org/doc/draft-acosta-crypto-agility-manifest/03/) was [posted on 29 December 2026](https://datatracker.ietf.org/submit/status/175105/). It describes JSON v3. The [IETF archive](https://www.ietf.org/archive/id/draft-acosta-crypto-agility-manifest-03.xml) matches the [repository XML](../draft/draft-acosta-crypto-agility-manifest-03.xml) byte for byte. This individual proposal has no IETF endorsement. Provisional [registration of the well-known suffix](https://www.iana.org/assignments/well-known-uris/) remains a proposal.

## Before the next submission

1. Confirm explicit author approval, the next available revision, contact details, date and [current IETF deadlines](https://datatracker.ietf.org/meeting/important-dates/).
2. Keep the posted XML intact. Start a new revision, update the renderer and workflow paths and check the schema, examples, references and regenerated Markdown and text. The individual draft leaves the stream unset. `xml2rfc` warns and uses its rendering default.
3. Run the [project checks](implementation-status.md#reproduce-required-checks) and confirm hosted CI passed on the exact submission commit. Run the strict check from the repository root, replacing the filename below with the candidate revision.

```sh
mkdir -p build
node_modules/.bin/idnits --mode submission --offline --output json draft/draft-acosta-crypto-agility-manifest-03.xml > build/idnits.json
python -m tools.idnits_gate build/idnits.json
```

Resolve every diagnostic. Routine CI uses `--repository` to allow only a lone `DOC_DATE_IN_PAST` warning at `rfc.front.date`. That exception does not apply to submission.

## Posting

Follow the [author guidance](https://authors.ietf.org/submitting-your-internet-draft) and use the [Datatracker submission tool](https://datatracker.ietf.org/submit/) with RFCXML v3. Review extracted metadata, complete any author confirmation and retain the receipt and posted URL. Report pending or failed submissions accurately.

Independent implementations, device testing and expert feedback improve the proposal. Posting alone establishes none of them. See [implementation limits](implementation-status.md).
