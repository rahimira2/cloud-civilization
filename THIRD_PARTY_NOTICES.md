# Third-Party Notices

Cloud Civilization is licensed under the MIT License (see [`LICENSE`](LICENSE)).
The repository also contains Work Orders and template files derived from the upstream
open-source projects listed below. Those files remain under their original licenses; the
copyright notices belong to the respective upstream authors.

## Upstream Projects

| Upstream project | Material in this repository | License | Copyright |
| :--- | :--- | :--- | :--- |
| [`cli/cli`](https://github.com/cli/cli) | `workorders/cli-cli/workorder.json` (inline modified `pkg/cmd/pr/merge/merge.go` and `merge_test.go`) | MIT ([LICENSE](https://github.com/cli/cli/blob/trunk/LICENSE)) | Copyright (c) 2019 GitHub Inc. |
| [`ddo/fast`](https://github.com/ddo/fast) | `workorders/ddo-fast/` (`fast.go`, `fast_test.go`, `README.md`, `.github/workflows/ci.yml`) | MIT ([LICENSE](https://github.com/ddo/fast/blob/master/LICENSE)) | Copyright (c) 2016 Ddo |
| [`epalmans/helpwanted`](https://github.com/epalmans/helpwanted) | `workorders/epalmans-helpwanted/` (source, tests, `package.json`, `README.md`, CI workflow) | MIT ([LICENSE](https://github.com/epalmans/helpwanted/blob/master/LICENSE)) | Copyright (c) 2018 Eddie Palmans |
| [`frozzare/helpwanted`](https://github.com/frozzare/helpwanted) | `workorders/frozzare-helpwanted/` (source, tests, `go.mod`, `go.sum`, `readme.md`, CI workflow) | MIT ([license](https://github.com/frozzare/helpwanted/blob/master/license)) | Copyright (c) 2017 Fredrik Forsmo |
| [`laurandarius/Issues-Hunt`](https://github.com/laurandarius/Issues-Hunt) | `workorders/laurandarius-Issues-Hunt/` (source, tests, `package.json`, `README.md`, CI workflow, `LICENSE`) | MIT (`workorders/laurandarius-Issues-Hunt/LICENSE`) | Copyright (c) 2019 fulin426 |
| [`m0nt4ld0/crucigrama`](https://github.com/m0nt4ld0/crucigrama) | `workorders/m0nt4ld0-crucigrama/` (source, tests, configuration, `package.json`, `package-lock.json`, `README.md`, CI workflow, `LICENSE`) | MIT (`workorders/m0nt4ld0/crucigrama/LICENSE`) | Copyright (c) 2026 crucigrama contributors |
| [`ShinNoNoir/twitterwebsearch`](https://github.com/ShinNoNoir/twitterwebsearch) | `workorders/ShinNoNoir-twitterwebsearch/` (source, tests, examples, `pyproject.toml`, `setup.py`, `README.md`, CI workflow) | MIT ([LICENSE.txt](https://github.com/ShinNoNoir/twitterwebsearch/blob/master/LICENSE.txt)) | Copyright (c) 2015 R. Vliegendhart |

Notes:

- `workorders/cli-cli/workorder.json` embeds modified copies of upstream Go source and test
  files directly in JSON `content` fields; the original MIT license and copyright apply.
- The `workorders/*/` template files were modified as part of the repairs described in the
  README and the Work Order commit messages; they are not pristine upstream snapshots.
- Upstream `LICENSE` files are linked above. The full MIT license text is reproduced below for
  convenience.

## MIT License Text

```text
MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
