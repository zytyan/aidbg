import { checkedWord, addr, alignment, annotations, dbg, dwarfIdentities, hostErrors, integer, jsState, lookupOnlyMember, m, maxAddress, memberOffset, memberStride, memberType, refinements, rounded, host, scalar, scalarSpec, selection, typeInfo, typeMethods, typeProperties, types, valueKeys, valueStore, view, voidType, word } from "aidbg:runtime/index";
import { makeValue } from "aidbg:runtime/value";
import { readBytes, writeBytes } from "aidbg:runtime/memory";
import { annotationAt, storageAddress, queueLookup } from "aidbg:runtime/dbg";
import { dwarfRows, dwarfType } from "aidbg:runtime/dwarf_types";

function create_valueKeys() {
    return {
        address: Symbol(),
        bytes: Symbol(),
        root: Symbol(),
        tid: Symbol(),
        inheritTid: Symbol(),
        parent: Symbol(),
        self: Symbol(),
        type: Symbol(),
        info: Symbol(),
        value: Symbol(),
        terminatedElement: Symbol(),
        readBytesMethod: Symbol(),
        writeBytesMethod: Symbol(),
        readMethod: Symbol(),
        inline: Symbol(),
        snapshot: Symbol(),
    };
}

function scalarBytes(kind, value, littleEndian = true) {
    const [native, width] = scalarSpec[kind];
    const bytes = new Uint8Array(width);
    if (kind === "ptr") word(value);
    else if (kind === "i64" || kind === "u64") {
        if (typeof value !== "bigint") throw new TypeError("expected bigint");
        const min = kind === "i64" ? -0x8000000000000000n : 0n;
        const max = kind === "i64" ? 0x7fffffffffffffffn : maxAddress;
        if (value < min || value > max) throw new RangeError("integer does not fit the C type");
    } else {
        if (typeof value !== "number") throw new TypeError("expected number");
        if (kind[0] !== "f") {
            const signed = kind[0] === "i", limit = 2 ** (width * 8 - Number(signed));
            if (!Number.isInteger(value) || value >= limit || value < (signed ? -limit : 0)) throw new RangeError("integer does not fit the C type");
        }
    }
    view(bytes)["set" + native](0,value,littleEndian);
    return bytes;
}

function create_typeMethods() {
    return {
        at(type,address,tid) {
            word(address);
            return makeValue(type, {[valueKeys.address]:address, [valueKeys.tid]:tid, [valueKeys.root]:jsState.addressGeneration()});
        },
        $readBytes(type,address) {
            word(address);
            return readBytes(address, staticStorageSize(type));
        },
        $writeBytes(type,address,bytes) {
            word(address);
            if (!(bytes instanceof Uint8Array)) throw new TypeError("expected Uint8Array");
            if (bytes.length !== staticStorageSize(type)) throw new RangeError("byte length differs from C storage size");
            if (bytes.length) writeBytes(address, bytes);
        },
        fromField(type,path,address,tid) {
            word(address);
            const offset = BigInt(fieldOffset(type,path));
            if (address < offset) throw new RangeError("field address precedes containing object");
            return typeMethods.at(type,address - offset,tid);
        },
        offsetOf: fieldOffset,
        layout: describeType,
        align(type,value) {
            const info = typeInfo(type);
            const explicitAlign = alignment(value);
            const align = Math.max(info.align, explicitAlign);
            const size = info.fields ? rounded(info.size, align) : info.size;
            return descriptor({...info, align, size, explicitAlign:align});
        },
        be: type => descriptor({...typeInfo(type), littleEndian:false}),
        le: type => descriptor({...typeInfo(type), littleEndian:true}),
        value(type,value) {
            return makeValue(type, {[valueKeys.bytes]:encodeValue(typeInfo(type), value)});
        },
        pointee(type) {
            const {element} = typeInfo(type);
            return typeInfo(element).kind === "self" ? element : resolve(element);
        },
        nullTerminate(type,limit = 4096) {
            const info = typeInfo(type);
            limit = integer(limit, "invalid termination limit");
            const element = typeInfo(resolve(info.element));
            if (!limit || info.length !== undefined || !["scalar", "ptr"].includes(element.kind)
                || element.scalar.startsWith("f") || element.size % element.align) {
                throw new TypeError("unsupported terminated pointer type or length");
            }
            return descriptor({...info, terminated:limit});
        },
        element: type => typeInfo(type).element,
        field(type,name) {
            const {fields,members} = typeInfo(type);
            if (!Object.hasOwn(fields,name)) throw new Error("unknown C field " + name);
            return members[fields[name] + memberType];
        },
        refine,
        withFormatter(type,formatter) {
            if (typeof formatter !== "function") throw new TypeError("expected a formatter function");
            return descriptor({...typeInfo(type),formatter});
        },
    };
}

function create_typeProperties() {
    return {
        $size: {enumerable:true, get() {
            const info = typeInfo(this);
            return info.kind === "lazy" ? typeInfo(resolve(this)).size : info.size;
        }},
        $align: {enumerable:true, get() {
            const info = typeInfo(this);
            return info.kind === "lazy" ? typeInfo(resolve(this)).align : info.align;
        }},
    };
}

function descriptor(info) {
    const properties = {
        $size:typeProperties.$size, $align:typeProperties.$align, at:typeProperties.at,
        $readBytes:typeProperties.$readBytes, $writeBytes:typeProperties.$writeBytes,
        fromField:typeProperties.fromField, offsetOf:typeProperties.offsetOf, layout:typeProperties.layout, withFormatter:typeProperties.withFormatter,
    };
    if (info.align && info.kind !== "bitfield") properties.align = typeProperties.align;
    if (info.kind === "scalar" && info.size > 1) {
        properties.be = typeProperties.be;
        properties.le = typeProperties.le;
    }
    if (info.kind === "scalar" || info.kind === "ptr") properties.value = typeProperties.value;
    if (info.kind === "ptr") {
        properties.pointee = typeProperties.pointee;
        properties.nullTerminate = typeProperties.nullTerminate;
    }
    if (info.kind === "array") properties.element = typeProperties.element;
    if (info.fields) {
        properties.field = typeProperties.field;
        properties.refine = typeProperties.refine;
    }
    const type = Object.defineProperties({},properties);
    types.set(type,info);
    return Object.freeze(type);
}

function describeType(type) {
    const seen = new Set();
    function describe(type, name, depth) {
        const info = typeInfo(resolve(type));
        const align = info.explicitAlign ? "_Alignas(" + info.explicitAlign + ") " : "";
        const order = info.littleEndian === false ? " big-endian" : "";
        const label = name ? " " + name : "";
        if (seen.has(type) || depth > 24) return "<recursive type>" + label;
        if (info.kind === "ptr") {
            const element = typeInfo(info.element);
            const pointee = element.kind === "self" ? element : typeInfo(resolve(info.element));
            const extent = info.terminated !== undefined
                ? " " + (pointee.char ? "NUL-terminated UTF-8" : pointee.kind === "ptr" ? "NULL-terminated" : "zero-terminated") + ", max " + info.terminated
                :
                typeof info.length === "function" ? " context length" :
                info.length === undefined ? "" : " length " + info.length;
            seen.add(type);
            const target = pointee.kind === "self" ? "self" :
                pointee.fields ? pointee.kind + " " + (pointee.name ?? "<anonymous>") :
                describe(info.element,"",depth+1);
            const text = align + target + " *" + (name ?? "") + extent;
            seen.delete(type);
            return text;
        }
        if (info.kind === "array") {
            const count = typeof info.length === "function" ? "context length" : info.length ?? "";
            return align + describe(info.element,"",depth+1) + label + "[" + count + "]";
        }
        if (info.fields) {
            seen.add(type);
            const indent = "    ".repeat(depth + 1);
            const {members} = info;
            const lines = [align + (info.className === undefined ? info.kind : "class " + info.className) + " {"];
            let occupied = 0;
            for (let i = 0; i < members.length; i += memberStride) {
                const name = members[i];
                if (name === lookupOnlyMember) continue;
                const type = members[i + memberType], offset = members[i + memberOffset];
                const member = typeInfo(resolve(type));
                if (info.kind === "struct" && offset > occupied) lines.push(indent + "// padding: " + (offset - occupied));
                const bit = member.bit ? ", bitoffset: " + member.bit[0] : "";
                lines.push(indent + describe(type,name,depth+1) + "; // byteoffset: " + offset + bit);
                occupied = Math.max(occupied, offset + (member.bit ? Math.ceil((member.bit[0]+member.bit[1])/8) : member.size ?? 0));
            }
            if (info.size > occupied) lines.push(indent + "// tail padding: " + (info.size - occupied));
            lines.push("    ".repeat(depth) + "}" + label);
            seen.delete(type);
            if (info.pack !== undefined) lines.unshift("#pragma pack(" + info.pack + ")");
            return lines.join("\n");
        }
        const base = info.wideCharacter ? "wchar_t" : info.char ? "char" : info.scalar ? (info.scalar[0] === "f" ?
            (info.size === 4 ? "float" : "double") :
            (info.scalar[0] === "u" ? "uint" : "int") + info.scalar.slice(1) + "_t") : info.name ?? info.kind;
        const enumValues = info.enumerators ? " enum {" + Object.entries(info.enumerators).map(([key,value]) => key + " = " + value).join(", ") + "}" : "";
        return align + base + enumValues + label + (info.bit ? " : " + info.bit[1] : "") + order;
    }
    const info = typeInfo(resolve(type));
    return describe(type,"",0) + ";\n// sizeof: " + (info.size ?? "dynamic") +
        "\n// alignof: " + (info.align ?? "unknown");
}

function encodeValue(info, value) {
    if (info.enumerators && typeof value === "string") {
        if (!Object.hasOwn(info.enumerators, value)) throw new TypeError("unknown enumerator " + value);
        value = info.enumerators[value];
    }
    return scalarBytes(info.scalar, value, info.littleEndian);
}

function terminatedBytes(base, element, limit) {
    if (base === 0n) throw new RangeError("null pointer");
    const total = integer(element.size * limit, "terminated sequence is too large");
    const collected = [];
    let offset = 0;
    while (offset < total) {
        const length = Math.min(total - offset,4096);
        const chunk = host.readPrefix({address:checkedWord(addr(base,offset)), length});
        if (element.char) {
            const end = chunk.indexOf(0);
            if (end !== -1) {
                for(let i=0;i<end;i++) collected.push(chunk[i]);
                return Uint8Array.from(collected);
            }
            for(const byte of chunk) collected.push(byte);
            if (chunk.length < length) throw new Error("terminated sequence crosses unavailable memory");
            offset += length;
            continue;
        }
        for (let i = 0; i + element.size <= chunk.length; i += element.size) {
            const bytes = chunk.slice(i,i + element.size);
            if (bytes.every(byte => byte === 0)) return Uint8Array.from(collected);
            collected.push(...bytes);
        }
        if (chunk.length < length) throw new Error("terminated sequence crosses unavailable memory");
        offset += length;
    }
    throw new RangeError("terminator not found within the element limit");
}

function staticStorageSize(type) {
    const info = typeInfo(resolve(type));
    if (info.size === undefined || info.kind === "bitfield") {
        throw new TypeError("type has no independently addressable static storage");
    }
    return info.size;
}

function fieldOffset(type, path) {
    if (typeof path !== "string" || !path.length) throw new TypeError("expected a member path");
    let offset = 0;
    let remaining = path;
    while (remaining.length) {
        const info = typeInfo(resolve(type));
        if (remaining.startsWith("[")) {
            const index = /^\[(\d+)\]/.exec(remaining);
            if (!index || info.kind !== "array" || typeof info.length !== "number") {
                throw new TypeError("expected an index into a fixed array");
            }
            const element = integer(Number(index[1]), "invalid array index");
            if (element >= info.length) throw new RangeError("array index out of bounds");
            type = info.element;
            offset += element * staticStorageSize(type);
            remaining = remaining.slice(index[0].length);
        } else {
            const member = /^[^.\[\]]+/.exec(remaining)?.[0];
            const field = member && info.fields ? info.fields[member] : undefined;
            const fieldOffset = field === undefined ? undefined : info.members[field + memberOffset];
            if (!Number.isSafeInteger(fieldOffset)) throw new TypeError("unknown or dynamic C member");
            type = info.members[field + memberType];
            offset += fieldOffset;
            remaining = remaining.slice(member.length);
        }
        if (remaining.startsWith(".")) {
            remaining = remaining.slice(1);
            if (!remaining || /^[.\[\]]/.test(remaining)) throw new TypeError("invalid member path");
        } else if (remaining && !remaining.startsWith("[")) throw new TypeError("invalid member path");
    }
    if (typeInfo(resolve(type)).kind === "bitfield") throw new TypeError("bitfields have no byte offset");
    return integer(offset, "invalid byte offset");
}

function resolve(type, self) {
    for (let i = 0; i < 32; i++) {
        const info = typeInfo(type);
        if (info.kind === "self") {
            if (!self) throw new TypeError("self() must be used inside an aggregate");
            type = self;
        } else if (info.kind === "lazy") {
            info.result ??= info.getter();
            type = info.result;
        } else return type;
    }
    throw new TypeError("recursive type must contain a pointer");
}

function sequence(kind, type, length) {
    typeInfo(type);
    if (typeof length !== "function" && length !== undefined) length = integer(length, "invalid element count");
    const item = kind === "array" ? typeInfo(resolve(type)) : null;
    if (item && (!item.size || !item.align || item.kind === "bitfield" || item.size % item.align)) {
        throw new TypeError("array element must have a nonzero size divisible by its alignment");
    }
    return descriptor({kind, element:type, length, scalar:kind === "ptr" ? "ptr" : undefined,
        size:kind === "ptr" ? 8 : typeof length === "number" ? integer(length * item.size, "array size too large") : undefined,
        align:kind === "ptr" ? 8 : item.align});
}

function addMember(fields, members, name, type, offset, displayName = name, duplicatePrefix = "duplicate C field name ") {
    if (name != null) {
        if (Object.hasOwn(fields,name)) throw new TypeError(duplicatePrefix + name);
        fields[name] = members.length;
    }
    members.push(displayName,type,offset);
}

function promoteMembers(fields, members, overlaps, info, offset, duplicatePrefix) {
    for (const name of Object.keys(info.fields)) {
        const index = info.fields[name];
        if (info.kind === "union" || info.overlaps?.has(name)) overlaps.add(name);
        addMember(fields,members,name,info.members[index + memberType],
            offset + info.members[index + memberOffset],lookupOnlyMember,duplicatePrefix);
    }
}

function refine(originalType, fields) {
    const info = typeInfo(originalType);
    const layout = Object.assign(Object.create(null),info.fields);
    const members = info.members.slice();
    let result;
    for (const [name,replacement] of Object.entries(fields)) {
        const r = typeInfo(replacement);
        // A bounded recursive pointer should keep referring to the refined record.
        const type = r.kind === "ptr" && r.element === originalType ?
            descriptor({...r,element:descriptor({kind:"lazy",getter:() => result})}) : replacement;
        const original = layout[name];
        if (original === undefined) throw new TypeError("unknown C field " + name);
        const before = typeInfo(resolve(members[original + memberType])), after = typeInfo(resolve(type));
        if (before.kind !== after.kind || before.size !== after.size || before.align !== after.align) {
            throw new TypeError("refined field changes its C layout");
        }
        layout[name] = members.length;
        members.push(lookupOnlyMember,type,members[original + memberOffset]);
    }
    result = descriptor({...info,fields:layout,members});
    return result;
}

// A module and its callbacks retain exactly the layouts checked for it.
// Never scan debug images from a synchronous property access.
function scriptTypes(rows) {
    const revision = jsState.typeRevision();
    const api = Object.create(m);
    const explicit = {dwarf:new Map(), btf:new Map()};
    for (const [origin,name,graph,error] of rows) {
        let type;
        const read = () => {
            if (origin !== "c" && revision !== jsState.typeRevision()) throw new Error("target or debug information changed; resolve the type again");
            if (error) throw new Error(error);
            if (type === undefined) type = dwarfType({graph});
            const id = dwarfIdentities.get(type);
            return id && refinements.get(id.buildId + ":" + id.identity) || type;
        };
        if (origin === "auto" || origin === "c") Object.defineProperty(api,name,{get:read});
        else explicit[origin].set(name,read);
    }
    const lookup = table => name => {
        const read = table.get(name);
        if (!read) throw new Error("Type not prepared. Use a literal type name or await m.resolve(name). After attaching debug information use a new script.");
        return read();
    };
    Object.defineProperties(api,{
        fromDwarf:{value:lookup(explicit.dwarf)},
        fromBtf:{value:lookup(explicit.btf)},
    });
    return Object.freeze(api);
}

function create_m() {
    return {
        void: () => voidType,
        array: (type,length) => sequence("array",type,length),
        opaque: length => sequence("array",scalar("u8"),integer(length,"invalid opaque byte count")),
        pointer: (type,length) => sequence("ptr",type,length),
        char: () => descriptor({...typeInfo(scalar(jsState.arch === "aarch64" ? "u8" : "i8")), char:true}),
        cStr: limit => m.pointer(m.char()).nullTerminate(limit),
        dwarfIdentity(type) { return dwarfIdentities.get(type); },
        refineType(original,expected,fields) {
            const actual = dwarfIdentities.get(original);
            if (!actual || actual.buildId !== expected.buildId || actual.identity !== expected.identity)
                throw new TypeError("DWARF rule identity mismatch; inspect the current module and migrate the rule");
            const refined = refine(original,fields);
            refinements.set(actual.buildId + ":" + actual.identity,refined);
            dwarfIdentities.set(refined,actual);
            return refined;
        },
        storageLocation(address) {
            const loc = host.storageLocation(checkedWord(address));
            if (!loc) throw new Error("address has no verified ELF build ID");
            return Object.freeze({buildId:loc.buildId,offset:loc.offset});
        },
        annotate(location,type) {
            typeInfo(type);
            const rule = Object.freeze({...location});
            const address = storageAddress(rule);
            const loc = host.storageLocation(checkedWord(address));
            if (!loc || loc.buildId !== rule.buildId.toLowerCase()) throw new Error("storage module changed during query");
            const key = loc.buildId + ":" + loc.offset;
            const matches = annotations.get(key) ?? new Map();
            matches.set(rule.instance === undefined ? "*" : checkedWord(rule.instance), {location:rule,type});
            annotations.set(key,matches);
            return address;
        },
        storageAt(address) {
            const rule = annotationAt(address);
            if (rule) return rule.type.at(address);
            const typed = host.dataAt(checkedWord(address));
            const symbol = dbg.symbolAt(address);
            if (typed && symbol?.address === address) return dwarfType(typed).at(address);
        },
        async globalVar(name) {
            if (typeof name !== "string" || !name) throw new TypeError("expected a global variable name");
            const revision = jsState.typeRevision();
            const result = await host.globalVar(name);
            if (revision !== jsState.typeRevision()) throw new Error("target or debug information changed");
            return dwarfType(result).at(result.address);
        },
        async typeOfVar(name) {
            const generation = jsState.addressGeneration();
            const {tid,index:frame} = selection();
            const lookup = async localOnly => {
                const submit = () => host.typeOfVar({name, tid, frame, localOnly});
                const result = host.contextId() ? await submit() : await queueLookup(submit);
                if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
                if (result.diagnostic) host.variableWarning(result.diagnostic);
                return result.graph;
            };
            await Promise.resolve();
            if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
            if (annotations.size) {
                const local = await lookup(true);
                if (local) return dwarfType({graph:local});
                const globals = host.exactSymbols(name).filter(row => row.name === name && row.kind === "data");
                const addresses = new Set(globals.map(row => row.address));
                if (addresses.size === 1) {
                    const rule = annotationAt(globals[0].address);
                    if (rule) return rule.type;
                }
            }
            const graph = await lookup(false);
            return graph == null ? undefined : dwarfType({graph});
        },
        async resolve(name) {
            if (typeof name !== "string" || !name) throw new TypeError("expected a type name");
            const revision = jsState.typeRevision();
            const graph = await host.resolveType(name);
            if (revision !== jsState.typeRevision()) throw new Error("target or debug information changed");
            return dwarfType({graph});
        },
        setPrettyPrinter(type, printer) {
            typeInfo(type);
            if (printer === null) jsState.prettyPrinters.delete(type);
            else {
                if (typeof printer !== "function") throw new TypeError("expected a pretty-printer");
                jsState.prettyPrinters.set(type, printer);
            }
        },
        async findTypes(query, {exact = false, module:modulePath} = {}) {
            if (typeof query !== "string" || !query) throw new TypeError("expected a DWARF type query");
            const pattern = exact || /[*?\[]/.test(query) ? query : "*" + query + "*";
            const rows = [];
            for await (const row of dwarfRows(pattern, exact, true, modulePath)) rows.push(row);
            return rows;
        },
    };
}

function bound(store) {
    const root = store[valueKeys.root];
    if (root !== undefined && root !== jsState.addressGeneration()) {
        const error = new Error("value belongs to a previous target");
        hostErrors.add(error);
        throw error;
    }
}

function dynamicLength(info, store) {
    if (typeof info.length !== "function") return info.length;
    let length = info.length(store[valueKeys.parent]);
    if (valueStore(length) && length.$read) length = length.$read();
    return integer(length,"dynamic length must be a nonnegative safe integer");
}

export { scriptTypes, addMember, bound, create_m, create_typeMethods, create_typeProperties, create_valueKeys, descriptor, dynamicLength, encodeValue, promoteMembers, resolve, scalarBytes, terminatedBytes };
