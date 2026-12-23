import { checkedWord, lookupSymbol, UnreadableValue, activePrinters, addr, hostErrors, jsState, m, maxAddress, memberOffset, memberType, host, scalarSpec, standardPreviews, symbolLabel, typeInfo, valueKeys, valueStore, view, word } from "aidbg:runtime/index";
import { elementAt, readBitfield, readScalar, valueAddress, valueFormatOptions, valueOffset } from "aidbg:runtime/value";
import { bound, dynamicLength, resolve, terminatedBytes } from "aidbg:runtime/types";
import { fromUtf8 } from "aidbg:runtime/bridge";
import { readBytes } from "aidbg:runtime/memory";

function presentationRead(operation, address, length) {
    if (jsState.activeFormat && address + BigInt(length) > maxAddress) {
        throw new UnreadableValue(address, "address range overflow");
    }
    const result = operation({address:checkedWord(address), length, format:jsState.activeFormat !== undefined});
    if (result?.unreadable !== undefined) throw new UnreadableValue(address,result.unreadable);
    return result;
}

function formatScalar(value, info, options) {
    if (info.wideCharacter && options.wchar === "character" && value >= 0 && value <= 0x10ffff && !(value >= 0xd800 && value <= 0xdfff)) {
        return JSON.stringify(String.fromCodePoint(Number(value)));
    }
    const name = options.enums !== "raw" && info.enumerators &&
        Object.entries(info.enumerators).find(([, n]) => BigInt(n) === BigInt(value))?.[0];
    return name || (info.kind === "ptr" || info.kind === "fn" ? word(value) : String(value));
}

function formatValue(store, requestedOptions) {
    let checked;
    try { checked = valueFormatOptions(requestedOptions); }
    catch (error) {
        if (error instanceof Error) hostErrors.add(error);
        throw error;
    }
    if (jsState.activeFormat) return jsState.activeFormat.nested(store, checked, requestedOptions !== undefined);
    const path = [];
    let remaining = checked.maxNodes, exhausted = false;
    const unreadable = (error, pointer) => {
        if (!(error instanceof UnreadableValue)) throw error;
        return "<unreadable: " + error.message.slice(0,120) +
            (error.address === pointer ? "" : " @ " + word(error.address)) + ">";
    };
    const crop = (count, unit) => "… " + count + " more " + unit;
    const noBudget = () => {
        if (remaining > 0) return false;
        exhausted = true;
        return true;
    };
    const onPath = (type,self,base,length) => path.some(view =>
        view.type === type && view.self === self && view.base === base && view.length === length);
    const walk = (item, options, depth, hops, inUnion, child = false, sourcePointer = false, sample) => {
        bound(item);
        if (noBudget()) return "<max nodes>";
        remaining--;
        const type = item[valueKeys.type], info = item[valueKeys.info], {kind} = info;
        const value = item[valueKeys.value], address = item[valueKeys.address];
        const self = info.fields ? undefined : item[valueKeys.self];
        const printer = info.formatter ?? jsState.prettyPrinters.get(type);
        if (printer && !activePrinters.has(type)) {
            const nested = jsState.activeFormat.nested;
            jsState.activeFormat.nested = (target, explicit, override) =>
                walk(target, override ? explicit : options, depth + Number(target !== item), hops, inUnion, true);
            activePrinters.add(type);
            try {
                const result = printer(value);
                if (result !== undefined) {
                    if (typeof result !== "string") throw new TypeError("formatter must return a string");
                    return result;
                }
            } catch (error) {
                if (error instanceof UnreadableValue) return unreadable(error);
                if (hostErrors.has(error)) throw error;
                return "<formatter error: " + String(error?.message ?? error).slice(0,120) + ">";
            } finally {
                activePrinters.delete(type);
                jsState.activeFormat.nested = nested;
            }
        }
        // Only plain fields of this exact display operation use the sample.
        // In particular, never route reads made by custom printers through it.
        const load = () => sample === undefined ? readScalar(item) :
            sample.data["get" + scalarSpec[info.scalar][0]](sample.offset,info.littleEndian ?? true);
        if (kind === "scalar" || kind === "bitfield" || kind === "fn") {
            const scalar = kind === "scalar" ? load() : kind === "bitfield" ? readBitfield(item) : valueAddress(item);
            return formatScalar(info.boolean ? Boolean(scalar) : scalar,info,options);
        }
        const base = kind === "ptr" ? load() : address;
        const element = info.element === undefined ? undefined : resolve(info.element,item[valueKeys.self]);
        const scalar = element === undefined ? undefined : typeInfo(element);
        let annotate;
        if (kind === "ptr") {
            if (base === 0n) return "NULL";
            annotate = () => {
                const row = lookupSymbol(base);
                return word(base) + symbolLabel(row);
            };
            if (inUnion) return annotate();
            if (scalar?.char && info.length === undefined) {
                if (depth >= options.maxDepth) return annotate() + " <max depth>";
                const limit = info.terminated ?? 4096;
                const count = Math.min(limit, options.maxStringLength + 1);
                const data = presentationRead(host.readPrefix,base,count);
                const end = data.indexOf(0);
                const text = JSON.stringify(fromUtf8(data.slice(0,end < 0 ? options.maxStringLength : end)));
                if (end >= 0) return text;
                if (data.length < count) return text + " <unreadable @ " + word(addr(base,data.length)) + ">";
                return text + (count > options.maxStringLength ? " … (truncated)" : " <unterminated string>");
            }
        }
        const length = kind === "opaque" ? info.size :
            (kind === "array" || kind === "ptr") ? dynamicLength(info,item) : undefined;
        if (kind === "ptr" && length === undefined && info.terminated === undefined) {
            const label = annotate();
            if (hops >= options.deref || !scalar?.size || scalar.kind === "fn") return label;
            if (onPath(type,self,address,length)) return label + " <cycle>";
            if (depth >= options.maxDepth) return label + " <max depth>";
            if (noBudget()) return label + " <max nodes>";
            path.push({type,self,base:address,length});
            try {
                const target = valueStore(elementAt(item,element,base,0));
                const result = walk(target,options,depth + Number(scalar.kind === "ptr"),hops+1,false,true,true);
                return label + (result === "<cycle>" ? " " : " -> ") + result;
            } catch (error) {
                return label + " " + unreadable(error,base);
            } finally {
                path.pop();
            }
        }
        if (depth >= options.maxDepth) return (annotate ? annotate() + " " : "") + "<max depth>";
        if (kind === "array" && length === undefined) return "<array length unknown>";
        if (kind === "array" && scalar?.char && scalar.size === 1 &&
            !scalar.formatter && !jsState.prettyPrinters.has(element)) {
            if (length === 0) return '""';
            const count = Math.min(length, options.maxStringLength);
            if (count === 0) return '"" … (truncated)';
            const data = base === undefined ? item[valueKeys.bytes].subarray(0,count) : presentationRead(host.readPrefix, base, count);
            const end = data.indexOf(0);
            const text = JSON.stringify(fromUtf8(end < 0 ? data : data.slice(0, end)));
            if (end >= 0) return text;
            if (data.length < count) return text + " <unreadable @ " + word(addr(base,data.length)) + ">";
            return count < length ? text + " … (truncated)" : text;
        }
        if (onPath(type,self,base,length)) {
            return "<cycle>";
        }
        path.push({type,self,base,length});
        const descend = (get, row) => {
            try { return walk(valueStore(get()), options, depth+1, hops, inUnion || kind === "union", true, false, row); }
            catch (error) { return unreadable(error); }
        };
        try {
            if (info.fields) {
                const preview = base === undefined ? undefined : standardPreviews.get(type)?.(base, options, (element, start, count) =>
                    descend(() => m.array(element, count).at(start)), (start, length) => {
                        const count = Math.min(length, options.maxElements, remaining);
                        const data = count ? presentationRead(host.read, start, Math.ceil(count / 8)) : [];
                        const values = Array.from({length:count}, (_, i) => String(Boolean(data[i >> 3] & (1 << (i & 7)))));
                        if (count < Math.min(length, options.maxElements)) exhausted = true;
                        remaining -= count;
                        if (count < length) values.push(crop(length - count,"elements"));
                        return "[" + values.join(", ") + "]";
                    }, (type, address) => noBudget() ? undefined : descend(() => type.at(address)));
                if (preview !== undefined) return preview;
                const names = Object.keys(info.fields);
                const lines = [];
                let firstError, successes = 0;
                const visible = names.slice(0,Math.min(options.maxFields,remaining));
                const row = sample ?? formatRecords(type,base,visible,1,options,hops)?.(0);
                for (const name of names.slice(0,options.maxFields)) {
                    if (noBudget()) break;
                    const overlapping = info.overlaps?.has(name);
                    const label = name + ": " + (overlapping ? "<union member> " : "");
                    try {
                        lines.push(label + walk(valueStore(value[name]), options, depth+1, hops,
                            inUnion || kind === "union" || overlapping, true, false, row?.get(name)));
                        successes++;
                    } catch (error) {
                        lines.push(label + unreadable(error));
                        firstError ??= error;
                    }
                }
                if (firstError && !successes && sourcePointer) throw firstError;
                if (lines.length < names.length) lines.push(crop(names.length-lines.length,"fields"));
                const indent = " ".repeat(options.indent * (depth+1));
                let heading = kind === "union" ? "union" + (info.name ? " " + info.name : "") : info.name ?? kind;
                if (!child && address !== undefined && options.deref > 0) heading += " @" + word(address);
                return heading + " {" + (lines.length ? "\n" + lines.map(line => indent + line).join("\n") +
                    "\n" + " ".repeat(options.indent * depth) : "") + "}";
            }
            const output = [];
            const max = Math.min(length ?? info.terminated ?? 0, options.maxElements);
            const count = Math.min(max,remaining);
            if (count < max) exhausted = true;
            if (base !== undefined && length !== undefined && scalar?.kind === "scalar" && !scalar.formatter && !jsState.prettyPrinters.has(element)) {
                try {
                    for (const n of scalarRange(scalar,base,count)) output.push(formatScalar(scalar.boolean ? Boolean(n) : n,scalar,options));
                    remaining -= count;
                } catch (error) {
                    if (!(error instanceof UnreadableValue)) throw error;
                }
            }
            let records;
            if (count > 1 && length !== undefined && scalar?.fields && depth+1 < options.maxDepth) {
                const names = Object.keys(scalar.fields).slice(0,options.maxFields);
                if (count * (1+names.length) <= remaining) {
                    records = formatRecords(element,base,names,count,options,hops);
                }
            }
            let terminated = false;
            for (let i = output.length; i < count && !noBudget(); i++) {
                if (kind === "opaque" || length === undefined) {
                    try {
                        const width = scalar?.size ?? 1;
                        const bytes = base === undefined ? item[valueKeys.bytes].subarray(i*width,(i+1)*width)
                            : readBytes(valueOffset(base,i*width),width);
                        if (length === undefined && bytes.every(byte => byte === 0)) {
                            terminated = true;
                            break;
                        }
                        if (kind === "opaque") {
                            remaining--;
                            output.push(String(bytes[0]));
                            continue;
                        }
                    } catch (error) {
                        remaining--;
                        output.push(unreadable(error));
                        if (length === undefined) { terminated = true; break; }
                        continue;
                    }
                }
                output.push(descend(() => elementAt(item,element,base,i),records?.(i)));
            }
            if (length !== undefined && output.length < length) output.push(crop(length-output.length,"elements"));
            if (length === undefined && !terminated) output.push("… <truncated sequence>");
            return "[" + output.join(", ") + "]";
        } finally {
            path.pop();
        }
    };
    jsState.activeFormat = {nested:walk};
    try {
        let text;
        try { text = walk(store,checked,0,0,false); }
        catch (error) { text = unreadable(error); }
        return text + (exhausted ? "\n* Formatting truncated: node budget exhausted." : "");
    } finally {
        jsState.activeFormat = undefined;
    }
}

// Decode a contiguous leaf range in one target read. Aggregate and dynamic
    // members use the existing typed views, including bitfields and length hooks.
function scalarRange(element, base, count) {
    if (!count) return [];
    const spec = scalarSpec[element.scalar];
    const result = new Array(count);
    const perChunk = Math.floor(16384 / element.size);
    for (let i = 0; i < count; i += perChunk) {
        const length = Math.min(count - i, perChunk);
        const data = view(readBytes(valueOffset(base,i * element.size), length * element.size));
        for (let j = 0; j < length; j++) {
            result[i+j] = data["get" + spec[0]](j * element.size, element.littleEndian ?? true);
        }
    }
    return result;
}

function plainPointer(info, self) {
    return info.kind === "ptr" && info.length === undefined && info.terminated === undefined
        && !typeInfo(resolve(info.element,self)).char;
}

// Compile only the visible flat leaves. A formatter can execute arbitrary JS,
// so dynamic fields and printers must retain the original walk order.
function formatRecords(type, base, names, count, options, hops) {
    const info = typeInfo(type);
    if (!info.size || !names.length || names.length * count < 2 || names.length * count > 256 ||
        info.size * count > 16384 || info.formatter || jsState.prettyPrinters.has(type) ||
        standardPreviews.has(type) || info.tail || info.kind === "union") return;
    const offsets = new Map(), ranges = [];
    let width = 0;
    for (const name of names) {
        const i = info.fields[name], field = info.members[i + memberType];
        const desc = typeInfo(field), offset = info.members[i + memberOffset];
        if (desc.formatter || jsState.prettyPrinters.has(field) || info.overlaps?.has(name)) return;
        if (desc.kind !== "scalar") {
            if (desc.kind !== "ptr" || typeInfo(desc.element).kind === "lazy") return;
            if (options && (!plainPointer(desc,type) ||
                hops < options.deref && typeInfo(resolve(desc.element,type)).size)) return;
        }
        if (!desc.size || offset + desc.size > info.size) return;
        offsets.set(name,width);
        width += desc.size;
        ranges.push([offset,desc.size]);
    }
    for (let i=1; i<count; i++) {
        for (let j=0; j<names.length; j++) {
            const [offset,size] = ranges[j];
            ranges.push([i * info.size + offset,size]);
        }
    }
    if (base === undefined || base + BigInt(info.size * count) > maxAddress) return;
    const bytes = plannedBytes(base,ranges,options !== undefined);
    // Preserve field-level unreadable markers on a partially mapped record.
    if (bytes === undefined) return;
    const data = view(bytes);
    return i => ({ get(name) { return {data,offset:i*width + offsets.get(name)}; } });
}

function plannedBytes(base,ranges,format) {
    const data = host.readPlan([checkedWord(base),ranges,format]);
    if (data?.unreadable === undefined) return data;
}

const recordPlans = new WeakMap();
function recordPlan(type, depth = 0) {
    if (depth > 16) return undefined;
    if (recordPlans.has(type)) return recordPlans.get(type);
    const info = typeInfo(type);
    if (!info.fields || info.tail || !info.size) return undefined;
    const fields = [];
    for (const [name,index] of Object.entries(info.fields)) {
        const member = resolve(info.members[index + memberType],type);
        const offset = info.members[index + memberOffset];
        const descriptor = typeInfo(member);
        if (descriptor.kind === "scalar" || plainPointer(descriptor,type)) {
            fields.push({name,offset,descriptor});
        } else {
            const nested = recordPlan(member,depth+1);
            if (!nested) return undefined;
            fields.push({name,offset,nested});
        }
    }
    const plan = {type,size:info.size,fields};
    recordPlans.set(type,plan);
    return plan;
}

function presentValue(store, options) {
    bound(store);
    if (options !== undefined && (options === null || typeof options !== "object")) {
        throw new TypeError("expected Value conversion options");
    }
    const pointer = options?.pointer === undefined ? "bigint" : options.pointer;
    if (pointer !== "bigint" && pointer !== "string") throw new TypeError("invalid pointer conversion option");
    const seen = new Map();
    let budget = 1000000;
    const convert = (value, info) => {
        if (info.kind === "ptr") return value === 0n ? null : pointer === "string" ? word(value) : value;
        return info.boolean ? Boolean(value) : value;
    };
    const convertTerminated = (items, element) => {
        if (!Array.isArray(items)) return items;
        const info = typeInfo(element);
        if (info.kind !== "ptr") return items;
        return items.map(item => typeof item === "bigint" ? convert(item,info) :
            convertTerminated(item,resolve(info.element)));
    };
    const conversionViews = (type, self) => {
        let entries = seen.get(type);
        if (!entries) seen.set(type, entries = new Map());
        let views = entries.get(self);
        if (!views) entries.set(self, views = new Map());
        return views;
    };
    const record = (plan, data, offset, base) => {
        const views = conversionViews(plan.type,undefined);
        const key = String(addr(base,offset)) + ":undefined";
        if (views.has(key)) return views.get(key);
        const output = {};
        views.set(key,output);
        for (const {name,offset:field,descriptor,nested} of plan.fields) {
            if (--budget < 0) throw new RangeError("Value conversion resource limit reached");
            const at = offset + field;
            const value = nested ? record(nested,data,at,base) :
                convert(data["get" + scalarSpec[descriptor.scalar][0]](at,descriptor.littleEndian ?? true),descriptor);
            Object.defineProperty(output,name,{value,enumerable:true, writable:true, configurable:true});
        }
        return output;
    };
    const walk = (item, depth) => {
        if (--budget < 0 || depth > 64) throw new RangeError("Value conversion resource limit reached");
        const type = item[valueKeys.type], info = item[valueKeys.info], kind = info.kind;
        const value = item[valueKeys.value];
        if (kind === "scalar" || kind === "bitfield" || kind === "fn") {
            const scalar = kind === "scalar" ? readScalar(item) : kind === "bitfield" ? readBitfield(item) : valueAddress(item);
            return info.boolean ? Boolean(scalar) : scalar;
        }
        const base = kind === "ptr" ? readScalar(item) : item[valueKeys.address];
        const element = info.element === undefined ? undefined : resolve(info.element,item[valueKeys.self]);
        const scalar = element === undefined ? undefined : typeInfo(element);
        if (kind === "ptr" && base === 0n) return null;
        if (kind === "ptr" && scalar?.char && info.length === undefined) {
            const limit = info.terminated ?? 4096;
            if (limit > budget) throw new RangeError("string conversion budget exceeded");
            return fromUtf8(terminatedBytes(base,scalar,limit));
        }
        const length = kind === "opaque" ? info.size :
            (kind === "array" || kind === "ptr") ? dynamicLength(info,item) : undefined;
        if (kind === "ptr" && length === undefined && info.terminated === undefined) return convert(base,info);
        if (kind === "array" && length === undefined) throw new TypeError("array length is unknown");
        const self = info.fields ? undefined : item[valueKeys.self];
        const views = conversionViews(type,self);
        const key = base === undefined ? value : String(base) + ":" + length;
        if (views.has(key)) return views.get(key);
        const plan = base !== undefined && scalar?.fields ? recordPlan(element) : undefined;
        const ownPlan = base !== undefined && info.fields ? recordPlan(type) : undefined;
        if (ownPlan && ownPlan.size <= 16384) {
            return record(ownPlan,view(plannedBytes(base,[[0,ownPlan.size]],false)),0,base);
        }
        const output = info.fields ? {} : [];
        views.set(key,output);
        const child = value => walk(valueStore(value),depth+1);
        if (info.fields) {
            for (const name of Object.keys(info.fields)) {
                Object.defineProperty(output,name,{value:child(value[name]),
                    enumerable:true, writable:true, configurable:true});
            }
        } else if (length === undefined) {
            if (info.terminated > budget) throw new RangeError("terminated sequence conversion budget exceeded");
            const items = value.$deref();
            budget -= items.length;
            const result = pointer === "string" ? convertTerminated(items,element) : items;
            views.set(key,result);
            return result;
        } else {
            if (length > budget) throw new RangeError("Value conversion element limit reached");
            if (kind === "opaque") {
                for (let i = 0; i < length; i += 16384) {
                    const bytes = base === undefined ? item[valueKeys.bytes].subarray(i,i+16384)
                        : readBytes(addr(base,i),Math.min(16384,length-i));
                    output.push(...bytes);
                }
                budget -= length;
            } else if (base !== undefined && scalar && (scalar.kind === "scalar" || plainPointer(scalar,item[valueKeys.self]))) {
                for (const n of scalarRange(scalar,base,length)) output.push(convert(n,scalar));
                budget -= length;
            } else if (plan && plan.size <= 16384) {
                const stride = Math.floor(16384 / plan.size);
                for (let i = 0; i < length; i += stride) {
                    const count = Math.min(length-i,stride);
                    const baseAddress = addr(base,i * plan.size);
                    const data = view(plannedBytes(baseAddress,[[0,count * plan.size]],false));
                    for (let j = 0; j < count; j++) output.push(record(plan,data,j * plan.size,baseAddress));
                }
                budget -= length;
            } else {
                for (let i = 0; i < length; i++) output.push(child(value[i]));
            }
        }
        return output;
    };
    return walk(store,0);
}

export { formatRecords, formatValue, presentValue, presentationRead };
