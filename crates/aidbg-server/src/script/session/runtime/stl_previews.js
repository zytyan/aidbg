import { host } from "aidbg:runtime/index";
import { valueOffset } from "aidbg:runtime/value";
import { presentationRead } from "aidbg:runtime/value_format";
import { fromUtf8 } from "aidbg:runtime/bridge";
import { typeInfo, view, word } from "aidbg:runtime/index";

function standardPreview(name, nodes, root, typeAt) {
    const layout = nodes[root];
    if (!name || layout.kind !== "aggregate") return;
    function field(id, keys, offset = 0, depth = 0, limit = nodes[id].size) {
        if (depth > 24) return;
        const info = nodes[id];
        for (const member of info.fields ?? []) {
            const at = offset + member.offset;
            if (member.name == null && !member.bit) {
                const result = field(member.ty, keys, at, depth + 1, limit);
                if (result) return result;
            }
            if (member.name !== keys[0]) continue;
            if (keys.length === 1) {
                const type = typeAt(member.ty);
                const extent = member.bit ? Math.ceil((member.bit[0] + member.bit[1]) / 8) : type.$size;
                if (extent !== undefined && at + extent <= limit) {
                    return {at,type,id:member.ty,info:nodes[member.ty],bit:member.bit};
                }
            } else {
                const result = field(member.ty, keys.slice(1), at, depth + 1, limit);
                if (result) return result;
            }
        }
        for (const [at, base] of info.bases ?? []) {
            const result = field(base, keys, offset + at, depth + 1, limit);
            if (result) return result;
        }
    }
    const find = (...paths) => paths.map(path => field(root, path)).find(Boolean);
    const read = (slot, base) => slot.type.at(valueOffset(base,slot.at)).$read();
    const sizeSlot = slot => !slot?.bit && slot?.info.kind === "scalar" && slot.info.scalar === "u64";
    if (name.startsWith("std::array<")) {
        const data = find(["_M_elems"], ["__elems_"]);
        if (data?.info.kind !== "array" || data.at !== 0 || data.type.$size !== layout.size) return;
        return (base, options, sequence) => {
            if (data.info.dimensions.length !== 1) return;
            return sequence(typeAt(data.info.element), base, data.info.dimensions[0]);
        };
    }
    const stringName = /^std::(w|u8|u16|u32)?string(_view)?$/.exec(name);
    if (stringName) {
        const data = find(["_M_dataplus", "_M_p"], ["_M_str"], ["__data_"]);
        const long = ["__r_", "__value_", "__l"];
        const longData = field(root,[...long,"__data_"]);
        const slot = data ?? longData;
        if (slot?.info.kind !== "pointer") return;
        const width = typeAt(slot.info.element).$size;
        const widths = {w:[2,4],u8:[1],u16:[2],u32:[4]};
        if (!(widths[stringName[1]] ?? [1]).includes(width)) return;
        const character = id => nodes[id].kind === "scalar" && typeAt(id).$size === width &&
            (stringName[1] === "w" ? nodes[id].wide_character : stringName[1] || nodes[id].character);
        const charPointer = slot => slot?.info.kind === "pointer" && character(slot.info.element);
        function readText(start,length,maxLength) {
            if (!start && length) return;
            const count = Number(length < BigInt(maxLength) ? length : BigInt(maxLength));
            const bytes = count ? presentationRead(host.read, start, count*width) : [];
            const truncated = BigInt(count) < length;
            let text = "";
            if (width === 1) text = fromUtf8(bytes);
            else {
                const data = view(Uint8Array.from(bytes));
                for (let i = 0; i < count; ++i) {
                    let cp = width === 2 ? data.getUint16(i*2,true) : data.getUint32(i*4,true);
                    if (width === 2 && cp >= 0xd800 && cp <= 0xdbff) {
                        if (i+1 === count && truncated) break;
                        const low = i+1 < count ? data.getUint16((i+1)*2,true) : 0;
                        if (low >= 0xdc00 && low <= 0xdfff) {
                            cp = 0x10000 + ((cp-0xd800)<<10) + low-0xdc00;
                            ++i;
                        }
                    }
                    text += String.fromCodePoint(cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? cp : 0xfffd);
                }
            }
            return JSON.stringify(text) + (truncated ? " … (truncated)" : "");
        }
        const size = find(["_M_string_length"], ["_M_len"], ["__size_"]);
        if (charPointer(data) && sizeSlot(size)) {
            return (base, options) => readText(read(data,base), read(size,base), options.maxStringLength);
        }
        if (stringName[2]) return;
        const short = ["__r_", "__value_", "__s"];
        const shortSize = field(root, [...short, "__size_"]);
        const shortData = field(root, [...short, "__data_"]);
        const shortFlag = field(root, [...short, "__is_long_"]);
        const longSize = field(root, [...long, "__size_"]);
        const longFlag = field(root, [...long, "__is_long_"]);
        if (!shortFlag || shortFlag.at !== longFlag?.at || shortFlag.bit?.[1] !== 1 ||
            shortFlag.bit[0] !== longFlag.bit?.[0] || shortSize?.at !== shortFlag.at ||
            shortSize.bit?.[1] !== 7 || shortSize.bit[0] + shortSize.bit[1] > 8 ||
            shortData?.info.kind !== "array" || !character(shortData.info.element) ||
            !charPointer(longData) || !sizeSlot(longSize)) return;
        return (base, options) => {
            const byte = presentationRead(host.read, valueOffset(base,shortFlag.at), 1)[0];
            if ((byte >> shortFlag.bit[0]) & 1) {
                return readText(read(longData,base), read(longSize,base), options.maxStringLength);
            }
            const length = (byte >> shortSize.bit[0]) & 0x7f;
            if (length >= shortData.type.$size / width) return;
            return readText(valueOffset(base,shortData.at), BigInt(length), options.maxStringLength);
        };
    }
    const isPtr = slot => slot?.info.kind === "pointer";
    const storageType = (slot, id) => slot && id != null && typeAt(id).$size === slot.type.$size;
    function related(id, key) {
        const info = nodes[id];
        if (info.related?.[key] !== undefined) return info.related[key];
        for (const [, base] of info.bases ?? []) {
            const result = related(base, key);
            if (result !== undefined) return result;
        }
    }
    const pointee = id => nodes[id]?.kind === "pointer" ? nodes[id].element : id;
    function elements(length, options, addressAt, render, element) {
        if (length < 0n || length > BigInt(Number.MAX_SAFE_INTEGER)) return;
        const count = Number(length), values = [];
        for (let i = 0; i < Math.min(count,options.maxElements); ++i) {
            const at = addressAt(i);
            if (at === undefined) return;
            const v = render(element,at);
            if (v === undefined) break;
            values.push(v);
        }
        if (values.length < count) values.push("… " + (count-values.length) + " more elements");
        return "[" + values.join(", ") + "]";
    }
    if (/^std::(?:unordered_)?(?:map|set)</.test(name)) {
        const tree = !name.startsWith("std::unordered_");
        const container = tree ? find(["_M_t"],["__tree_"]) : find(["_M_h"],["__table_"]);
        if (!container) return;
        const types = container.info.related ?? {};
        const node = pointee(types._Link_type ?? types.__node_type ?? types.__node_ptr ?? types.__node_pointer);
        if (nodes[node]?.kind !== "aggregate") return;
        const first = tree ? find(["_M_t","_M_impl","_M_header","_M_parent"],["__tree_","__pair1_","__value_","__left_"]) :
            find(["_M_h","_M_before_begin","_M_nxt"],["__table_","__p1_","__value_","__next_"]);
        const size = tree ? find(["_M_t","_M_impl","_M_node_count"],["__tree_","__pair3_","__value_"]) :
            find(["_M_h","_M_element_count"],["__table_","__p2_","__value_"]);
        const next = tree ? field(node,["_M_left"]) ?? field(node,["__left_"]) :
            field(node,["_M_nxt"]) ?? field(node,["__next_"]);
        const right = tree ? field(node,["_M_right"]) ?? field(node,["__right_"]) : undefined;
        const storage = field(node,["_M_storage"]) ?? field(node,["__value_","__cc_"]) ??
            field(node,["__value_","__cc"]) ?? field(node,["__value_"]);
        const element = layout.related?.value_type ?? container.info.related?.value_type;
        if (!storageType(storage,element) || !sizeSlot(size) || !isPtr(first) || !isPtr(next) || (tree && !isPtr(right))) return;
        return (base, options, sequence, bits, render) => {
            const stack = [], seen = new Set();
            let cursor = read(first,base);
            return elements(read(size,base), options, () => {
                if (tree) {
                    while (cursor) {
                        // A valid red-black tree with at most 2^53 elements has depth below 107.
                        if (stack.length >= 108 || seen.has(cursor)) return;
                        seen.add(cursor);
                        stack.push(cursor);
                        cursor = read(next,cursor);
                    }
                    cursor = stack.pop();
                } else {
                    if (seen.has(cursor)) return;
                    seen.add(cursor);
                }
                if (!cursor) return;
                const address = valueOffset(cursor,storage.at);
                cursor = read(tree ? right : next,cursor);
                return address;
            },render,typeAt(element));
        };
    }
    if (/^std::(?:forward_)?list</.test(name)) {
        const head = find(["_M_impl","_M_node"],["_M_impl","_M_head"],["__end_"],["__before_begin_","__value_"]);
        if (!head) return;
        const first = field(head.id,["_M_next"]) ?? field(head.id,["__next_"]);
        if (!isPtr(first)) return;
        const node = pointee(related(root,"_Node") ?? related(root,"__node_pointer") ?? first.info.element);
        const storage = field(node,["_M_storage"]) ?? field(node,["__value_"]) ?? field(node,["_M_data"]);
        const next = field(node,["_M_next"]) ?? field(node,["__next_"]);
        const element = related(root,"value_type") ?? (storage?.info.kind === "scalar" ? storage.id : undefined);
        if (!storageType(storage,element) || !isPtr(next)) return;
        return (base, options, sequence, bits, render) => {
            const sentinel = valueOffset(base,head.at);
            const end = name.startsWith("std::forward_list") ? 0n : sentinel;
            let cursor = read(first,sentinel);
            const values = [], seen = new Set();
            while (cursor !== end && values.length < options.maxElements) {
                if (!cursor || seen.has(cursor)) return;
                seen.add(cursor);
                const value = render(typeAt(element),valueOffset(cursor,storage.at));
                if (value === undefined) break;
                values.push(value);
                cursor = read(next,cursor);
            }
            if (cursor !== end) values.push("…");
            return "[" + values.join(", ") + "]";
        };
    }
    if (name.startsWith("std::deque<")) {
        const map = find(["_M_impl","_M_map"],["__map_","__begin_"]);
        if (!isPtr(map) || nodes[map.info.element].kind !== "pointer") return;
        const element = typeAt(nodes[map.info.element].element);
        if (!element.$size) return;
        const width = BigInt(element.$size);
        const mapEnd = find(["__map_","__end_"]);
        const start = find(["__start_"]);
        const size = find(["__size_","__value_"]);
        const iterator = nodes[related(root,"iterator")];
        // libc++ records the block element count in its iterator's last template argument.
        const extent = iterator?.name?.match(/^__deque_iterator<.*,\s*(\d+)[lLuU]*>$/)?.[1];
        function bounds(base) {
            if (extent && sizeSlot(size) && sizeSlot(start) && isPtr(mapEnd)) {
                const blocks = BigInt(extent), first = read(map,base), last = read(mapEnd,base);
                const offset = read(start,base), length = read(size,base);
                if (blocks && last >= first && (last-first)%8n === 0n &&
                    offset+length <= (last-first)/8n*blocks) return {first,offset,length,blocks};
                return;
            }
            const begin = find(["_M_impl","_M_start"]), finish = find(["_M_impl","_M_finish"]);
            if (!begin || begin.id !== finish?.id) return;
            const slots = ["_M_node","_M_first","_M_cur","_M_last"].map(key => field(begin.id,[key]));
            if (!slots.every(isPtr) || slots[0].id !== map.id || !slots.slice(1).every(s=>s.id === map.info.element)) return;
            const [first,block,cur,last] = slots.map(s=>read(s,valueOffset(base,begin.at)));
            const [end,endBlock,endCur,endLast] = slots.map(s=>read(s,valueOffset(base,finish.at)));
            const mapBase = read(map,base), capacity = find(["_M_impl","_M_map_size"]);
            if (!sizeSlot(capacity) || first < mapBase || end < first || (first-mapBase)%8n || (end-first)%8n ||
                end >= mapBase + read(capacity,base)*8n || cur < block || cur >= last || endCur < endBlock ||
                endCur >= endLast || last-block !== endLast-endBlock || (last-block)%width || (cur-block)%width ||
                (endCur-endBlock)%width) return;
            const blocks = (last-block)/width, offset = (cur-block)/width;
            return {first,blocks,offset,length:(end-first)/8n*blocks+(endCur-endBlock)/width-offset};
        }
        return (base, options, sequence, bits, render) => {
            const b = bounds(base);
            if (!b) return;
            let previous, block;
            return elements(b.length,options,i=>{
                const position = b.offset + BigInt(i), index = position / b.blocks;
                if (index !== previous) {
                    block = typeAt(map.info.element).at(valueOffset(b.first,index*8n)).$read();
                    previous = index;
                }
                if (block) return valueOffset(block,(position % b.blocks)*width);
            },render,element);
        };
    }
    if (name.startsWith("std::optional<")) {
        const engaged = find(["_M_payload","_M_engaged"],["__engaged_"]);
        const value = find(["_M_payload","_M_payload","_M_value"],["__val_"]);
        if (!engaged?.info.boolean || !value) return;
        return (base, options, sequence, bits, render) =>
            read(engaged,base) ? "optional(" + (render(value.type,valueOffset(base,value.at)) ?? "…") + ")" : "nullopt";
    }
    if (name.startsWith("std::variant<")) {
        const tag = find(["_M_index"],["__impl_","__index"]);
        const data = find(["_M_u"],["__impl_","__data"]);
        if (!data?.info.union || !/^u(?:8|16|32|64)$/.test(tag?.info.scalar)) return;
        const alternatives = [];
        for (let part = data; part?.info.union && alternatives.length < nodes.length;) {
            const leaf = field(part.id,["_M_first","_M_storage"]) ?? field(part.id,["__head","__value"]);
            if (!leaf) break;
            alternatives.push({at:part.at + leaf.at,type:leaf.type});
            const tail = field(part.id,["_M_rest"]) ?? field(part.id,["__tail"]);
            part = tail && {...tail,at:part.at + tail.at};
        }
        if (!alternatives.length) return;
        return (base, options, sequence, bits, render) => {
            const index = BigInt(read(tag,base));
            if (index === (1n << BigInt(tag.type.$size*8)) - 1n) return "variant(valueless)";
            const item = alternatives[Number(index)];
            if (item) return "variant[" + index + "](" + (render(item.type,valueOffset(base,item.at)) ?? "…") + ")";
        };
    }
    function tupleSlots(id) {
        const slots = [];
        function collect(id, offset) {
            const info = nodes[id];
            const index = /^(?:__tuple_leaf|_Head_base)<(\d+)[uUlL]*,/.exec(info.name ?? "");
            if (index) {
                const value = field(id,["_M_head_impl"]) ?? field(id,["__value_"]);
                if (value) slots.push({index:Number(index[1]),type:value.type,at:offset+value.at});
                else if (info.bases?.length === 1) {
                    const [at, base] = info.bases[0];
                    slots.push({index:Number(index[1]),type:typeAt(base),at:offset+at});
                }
                return;
            }
            for (const [at,base] of info.bases ?? []) collect(base,offset+at);
        }
        const base = field(id,["__base_"]);
        collect(base?.id ?? id,base?.at ?? 0);
        slots.sort((a,b)=>a.index-b.index);
        if (slots.every((s,i)=>s.index === i)) return slots;
    }
    if (name.startsWith("std::tuple<")) {
        const slots = tupleSlots(root);
        if (!slots?.length && name !== "std::tuple<>") return;
        return (base, options, sequence, bits, render) => {
            const values = [];
            for (const slot of slots.slice(0,options.maxElements)) {
                const value = render(slot.type,valueOffset(base,slot.at));
                if (value === undefined) break;
                values.push(value);
            }
            if (values.length < slots.length) values.push("… " + (slots.length-values.length) + " more elements");
            return "(" + values.join(", ") + ")";
        };
    }
    if (/^std::(?:unique|shared|weak)_ptr</.test(name)) {
        let ptr = find(["_M_ptr"],["__ptr_","__value_"],["__ptr_"]);
        if (!isPtr(ptr) && name.startsWith("std::unique_ptr<")) {
            const storage = find(["_M_t","_M_t"]);
            const first = storage && tupleSlots(storage.id)?.[0];
            if (first && typeInfo(first.type).kind === "ptr") ptr = {...first,at:storage.at+first.at};
        } else if (!isPtr(ptr)) return;
        if (!ptr || typeInfo(ptr.type).kind !== "ptr") return;
        return (base, options, sequence, bits, render) => {
            const at = valueOffset(base,ptr.at);
            if (name.startsWith("std::weak_ptr<")) {
                // The target can already be destroyed. Never follow a weak pointer.
                return "weak_ptr(" + word(ptr.type.at(at).$read()) + ")";
            }
            return (name.startsWith("std::shared_ptr<") ? "shared_ptr(" : "unique_ptr(") +
                (render(ptr.type,at) ?? "…") + ")";
        };
    }
    if (/^std::vector<bool(?:,|>)/.test(name)) {
        const begin = find(["_M_impl","_M_start","_M_p"], ["__begin_"]);
        if (begin?.info.kind !== "pointer" || nodes[begin.info.element].scalar !== "u64") return;
        const end = find(["_M_impl","_M_finish","_M_p"]);
        const offset = find(["_M_impl","_M_finish","_M_offset"]);
        const capacity = find(["_M_impl","_M_end_of_storage"]);
        if (end?.info.kind === "pointer" && end.info.element === begin.info.element &&
            capacity?.info.kind === "pointer" && capacity.info.element === begin.info.element && offset?.info.scalar === "u32") {
            return (base, options, sequence, bits) => {
                const start = read(begin,base), finish = read(end,base), limit = read(capacity,base);
                const tail = read(offset,base);
                if (tail > 63 || finish < start || limit < finish || (finish - start) % 8n ||
                    (finish === limit && tail) || (!start && limit)) return;
                const length = (finish - start) * 8n + BigInt(tail);
                if (length <= BigInt(Number.MAX_SAFE_INTEGER)) return bits(start, Number(length));
            };
        }
        const size = find(["__size_"]);
        if (!sizeSlot(size)) return;
        return (base, options, sequence, bits) => {
            const start = read(begin,base), length = read(size,base);
            if ((!start && length) || length > BigInt(Number.MAX_SAFE_INTEGER)) return;
            return bits(start, Number(length));
        };
    }
    if (name.startsWith("std::vector<") && !/^std::vector<bool(?:,|>)/.test(name)) {
        const start = find(["_M_impl", "_M_start"], ["__begin_"]);
        const finish = find(["_M_impl", "_M_finish"], ["__end_"]);
        const end = find(["_M_impl", "_M_end_of_storage"], ["__cap_"], ["__end_cap_", "__value_"], ["__end_cap_"]);
        if (start?.info.kind !== "pointer" || finish?.info.kind !== "pointer" || end?.info.kind !== "pointer" ||
            start.info.element !== finish.info.element || start.info.element !== end.info.element) return;
        const element = typeAt(start.info.element);
        if (!element.$size) return;
        const width = BigInt(element.$size);
        return (base, options, sequence) => {
            const first = read(start, base), last = read(finish, base), capacity = read(end, base);
            if (first > last || last > capacity || (first === 0n && capacity !== 0n) ||
                (last - first) % width || (capacity - first) % width ||
                last - first > BigInt(Number.MAX_SAFE_INTEGER)) return;
            return sequence(element, first, Number((last - first) / width));
        };
    }
}

export { standardPreview };
