# agtp.cc

The Agent Graph Trust Protocol (AGTP) specification, served at <https://agtp.cc/> by GitHub Pages from `main`.

AGTP is a way to say, with proof, how well an agent did something, and to let others learn from it. The current
version is **3.0, Editor's Draft, 28 December 2026**.

## Layout

| Path | What it is |
| --- | --- |
| `index.html`, `v3/terms.html` | **Generated.** Edit `src/` and rebuild. |
| `src/` | The text, figures, stylesheet and build script. |
| `v3/*.schema.json`, `v3/context.jsonld` | The 3.0 schemas and context, edited by hand. |
| `v3/examples/`, `v3/vectors/`, `v3/manifest.json` | **Generated** and signed by `reference/make-vectors.mjs`. |
| `reference/agtp.mjs` | A short implementation of every check in the specification. |
| `tests/` | The tests, including a separate Python implementation in `independent_v3.py`. |
| `2026/` | Dated drafts. They never change. |
| `context/`, `json/`, `assets/fonts/`, `test-fixtures/` | Files that 2.1 published or was tested with. `tests/frozen.json` pins them. |

## Building and testing

```bash
npm ci --ignore-scripts
python3 -m venv .test-venv && .test-venv/bin/pip install -r tests/requirements.txt
npm run build
npm test
```

`npm run build` signs the examples, computes the vectors and writes the page and the current dated draft. The same
source always gives the same bytes, and CI fails if the committed files differ.

The keys that sign the examples come from published phrases. They are for tests only.

## Editing

- A section is `<section id="…">` whose first child is a bare `<h2>`, `<h3>` or `<h4>`. `class="appendix"` makes it a
  lettered appendix, and `class="informative"` adds the non-normative notice.
- Examples are `<div class="example" data-title="…">`. `<!--JSON:path-->` shows a published file and
  `<!--SUBJECT:path-->` only its `credentialSubject`, so the page cannot drift from the signed files.
- `src/terms.json` lists every identifier under `https://agtp.cc/v3/terms#`.
- **Design.** Ground Sans for text and Ground Mono for code, loaded from `ground.cx`. Black, white and off-white
  (`#f5f5f3`) only, with no greys or transparency. Headings are set at regular weight. A test enforces this.

## Cutting a new draft

Change the date in `src/part01-head.html`, `reference/make-vectors.mjs`, `package.json` and the CI workflow, build, and
add the new address to `sitemap.xml`. Never rewrite a draft that has been published.

## Licence

| What | Licence |
| --- | --- |
| The text and figures of AGTP 3.0: `src/*.html`, `src/*.svg`, `src/terms.json`, `index.html`, `v3/terms.html`, `2026/ED-agtp-3.0-*` | [CC BY 4.0](LICENSE-CC-BY-4.0.txt) |
| The schemas, context, examples, test vectors and code: the rest of `v3/`, `reference/`, `tests/`, `src/build.py`, `src/style.css` | [Apache 2.0](LICENSE) |

Copyright 2024–2026 Newfoundation. JSON shown in the text is also available under Apache 2.0.

Not covered: the AGTP name, the 2.1 files (`2026/ED-agtp-2.1-*`, `context/`, `json/`), the fonts, and the files in
`test-fixtures/`, which keep the licences of their sources.

## Status

This document is not a product of the W3C, the IETF or any project it refers to.
