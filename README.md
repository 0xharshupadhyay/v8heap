# v8heap: JavaScript Memory Forensics

Volatility 3 plugins that read the heap of the V8 JavaScript engine from Windows and Linux memory images.

Node.js, Electron applications and Chromium browsers all run their JavaScript on V8. v8heap finds the V8 heap in such a process and shows what was on it: objects with their property names and values, strings, functions, source code, closures and binary buffers. It needs no symbols for V8 and no matching V8 build, because it measures the layout of the heap on the image itself.

## The plugins

| Module | Plugins | Reads |
|---|---|---|
| `windows.v8heap` | 15 | the V8 heap of a process in a Windows image |
| `linux.v8heap` | the same 15 | the V8 heap of a process in a Linux image |
| `windows.chromium` | 1 (`Session`) | the windows, tabs and navigation history of a Chromium browser |

| Plugin | Question it answers |
|---|---|
| `V8Info` | Which processes hold a V8 heap, and of which kind? |
| `V8Strings` | Which strings match an indicator (URLs, tokens, keys, wallet addresses and more), and which object holds each? |
| `V8Types` | Which JavaScript types are on the heap? |
| `V8ExtractObjects` | What does this object hold? |
| `V8Referrers` | Which objects point at this address? |
| `V8Scripts` | Which source code did the process compile? |
| `V8Functions` | Which functions exist, and what does their source say? |
| `V8Eval` | Which code was compiled at run time by `eval` or `new Function`? |
| `V8Modules` | Which modules did a Node.js or Electron process load? |
| `V8Closures` | Which variables did each function capture, and with which values? |
| `V8Buffers` | What do the ArrayBuffers and typed arrays contain? |
| `V8Wasm` | Which WebAssembly modules, instances and memories exist? |
| `V8ExtractProps` | What do all objects of one type hold? |
| `V8InstanceTypeAddr` | Where are the objects of one instance type (V8's number for a kind of object, as `V8Types` prints it)? |
| `V8JSONExporter` | Can I have the objects of one instance type, or a sample of all, as a JSON file? |

## Installation

You need Python 3.8 or later, Volatility 3 (2.27.0 or later) and `yara-python`.

Get the plugins:

```
git clone https://github.com/0xharshupadhyay/v8heap.git
cd v8heap
```

Create a virtual environment. On Linux:

```
python3 -m venv .venv
. .venv/bin/activate
```

On Windows:

```
py -m venv .venv
.venv\Scripts\activate
```

Install Volatility 3 and `yara-python` in it:

```
python -m pip install volatility3 yara-python
```

Then point Volatility at the plugins with `-p`:

```
vol -p volatility3/plugins -f memory.vmem windows.v8heap.V8Info --process-name node
```

Instead of using `-p`, you can copy the files into the same folders of your Volatility 3 installation.

As for every Volatility 3 plugin, the symbols of the image's operating system are needed. For Windows, Volatility downloads them on first use. For Linux, you need the [symbol table](https://volatility3.readthedocs.io/en/latest/symbol-tables.html) of the image's kernel.

## Usage

Name the processes with `--pid` or `--process-name`. Without them a heap plugin searches the processes of the image one after the other, which can take long. If you don't know which process to look at, `windows.pslist` and `windows.cmdline` show the candidates.

`V8ExtractObjects` and `V8JSONExporter` work on one process, so name it with `--pid`.

```
# 1. Find the heaps
vol -p volatility3/plugins -f memory.vmem windows.v8heap.V8Info --process-name node

# 2. Search the strings for indicators and show which object holds each one
vol -p volatility3/plugins -f memory.vmem windows.v8heap.V8Strings --pid 1544 --owners --deobfuscate

# 3. Open an object from the "Owner" column
vol -p volatility3/plugins -f memory.vmem windows.v8heap.V8ExtractObjects --pid 1544 --address 0x59c0139270 --depth 1

# 4. Look at the code
vol -p volatility3/plugins -f memory.vmem windows.v8heap.V8Functions --pid 1544 --name harvestAndPublish
vol -p volatility3/plugins -f memory.vmem windows.v8heap.V8Modules --pid 1544

# 5. Write the recovered scripts to a folder
mkdir out
vol -p volatility3/plugins -o out -f memory.vmem windows.v8heap.V8Scripts --pid 1544 --dump
```

For a Linux image, write `linux.v8heap` instead of `windows.v8heap`. For the tabs and history of a Chromium browser:

```
vol -p volatility3/plugins -f memory.vmem windows.chromium.Session
```

`Session` finds the browser's processes itself. If you name them with `--pid`, include the browser's main process, because only that one holds the session files.

Add `--help` after a plugin's name to see all its options.

## Example

This output comes from a Windows 11 test image. A Node.js program on it simulates a malicious npm package that collects tokens; all its values are made up. The output is shortened here.

`V8Strings --owners` finds the tokens and names the object that holds them:

```
PID   Address       Category      Preview                 Owner                Field
1544  0xf797594658  npm_token     npm_0000...             Object@0x59c0139270  npmToken
1544  0xf7975946b0  github_token  ghp_0000...             Object@0x59c0139270  githubToken
1544  0xf7975947a0  aws_key       AKIA0000...             Object@0x59c0139270  awsAccessKeyId
```

`V8ExtractObjects --address 0x59c0139270 --depth 1` opens that object:

```
Object  0x59c0139270
    2. npmrc            "//registry.npmjs.org/:_authToken=npm_0000..."
    3. npmToken         "npm_0000..."
    4. githubToken      "ghp_0000..."
    6. awsAccessKeyId   "AKIA0000..."
    9. envNames         <Array 0x59c0139700>
         [0]  NPM_TOKEN
         [1]  GITHUB_TOKEN
```

## Tested with

- **V8:** ten versions from 8.4 to 15.7, with full, compressed and sandboxed pointers
- **Runtimes:** Node.js 14, 16, 18, 20, 22, 23, 24 and 26, Electron 45, Edge 156 and Chrome 157
- **Systems:** Windows 10, Windows 11 and Ubuntu 24.04 (on Linux: Node.js 14, 24 and 26 only)
- **Volatility 3:** 2.28.2

## Limits

- Only memory that the image holds can be read. `V8Info --residency` shows how much of a heap was captured.
- The plugins also list objects that the program had already dropped, and sometimes data that only looks like an object. `V8Referrers` lists what points at an object, but the object that holds the pointer may itself have been dropped.
- Encrypted Chromium session files are reported, not decoded.
- 32-bit V8 and ARM64 have not been tested, and some builds older than V8 8.0 are declined.

## How it works

Every object on the V8 heap starts with a pointer to its *map*, which describes its type and layout. Maps are objects too: their pointer leads to a *meta map*, and a meta map points to itself. (Since V8 12.1, each JavaScript context has a meta map of its own as well.) v8heap finds the meta maps and searches the memory for everything that points to them, which gives all other maps. On these it measures the values that change from one V8 version to the next.

Finding the meta map by a byte signature and its reference to itself follows this paper: E. Wang, S. Zurowski, O. Duffy, T. Thomas, I. Baggili, *Juicing V8: A primary account for the memory forensics of the V8 JavaScript engine*, Forensic Science International: Digital Investigation 42, 301400 (2022), https://doi.org/10.1016/j.fsidi.2022.301400

## Authors

Harsh Upadhyay, Parag Rughani and Irfan Ahmed

## License

[Volatility Software License 1.0](https://www.volatilityfoundation.org/license/vsl-v1.0)
