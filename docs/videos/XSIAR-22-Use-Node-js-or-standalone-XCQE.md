# 22 · Use Node.js or standalone XCQE

[Watch 00:44](https://github.com/s-i-a-r-r/xsiar/raw/refs/heads/main/docs/videos/XSIAR-22-Use-Node-js-or-standalone-XCQE.mp4) · [Subtitles](XSIAR-22-Use-Node-js-or-standalone-XCQE.srt) · [Reference](../STANDALONE.md) · [All guides](README.md)

The Node.js snippets illustrate an integration. For runnable code with the request objects, see [the Node.js example](../../examples/xcqe_node.mjs) and [bridge fields](../XCQE.md#nodejs-and-other-hosts). The standalone library is a separate installation.

### 00:00 · Test the Node bridge

With Node.js and XSIAR installed, run this check from the repository. It provisions temporary software keys.

```sh
python tools/node_check.py
```

### 00:07 · Call from Node.js

Use a trusted Python path and a request from your application. The example helper sends JSON through a private pipe.

```js
import {xcqe} from './examples/xcqe_node.mjs'
const result = xcqe(request, pythonPath)
```

### 00:15 · Choose the operation

The child reads one JSON request on standard input. Encode binary fields as base64. Never log the request or response.

```sh
python -m xsiar.xcqe_bridge
```

### 00:23 · Read the response

Use the same binding on read. Supply all software keys and signer pins. Discard the result if the child fails.

```js
const {packet} = xcqe(encryptRequest, pythonPath)
const {data} = xcqe(
  {...decryptRequest, packet}, pythonPath)
```

### 00:30 · Build the separate library

For standalone Python, start a new environment in the 0.8.1 source tree. Build the library without the desktop.

```sh
python -m pip install -r requirements.lock
python tools/build_xcqe.py
```

### 00:37 · Install and test

Import from xsiar_xcqe in this environment. Keep keys, bindings and readers in that same package.

```sh
python -m pip install dist/xcqe/xsiar_xcqe-0.8.1-py3-none-any.whl
python tools/check_xcqe.py
```

[All videos](README.md) · [Next guide](XSIAR-23-Try-the-native-Rust-build.md)
