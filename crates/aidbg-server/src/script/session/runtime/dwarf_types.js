// @ts-check
import { jsState, dwarfIdentities, dwarfTypeFinalizer, dwarfTypes, m, refinements, host, scalar, standardPreviews, stringify, typeInfo, unsignedBits, voidType } from "aidbg:runtime/index";
import { addMember, descriptor, promoteMembers } from "aidbg:runtime/types";
import { standardPreview } from "aidbg:runtime/stl_previews";

async function *dwarfRows(pattern, exact = false, typesOnly = false, module) {
    const revision = jsState.typeRevision();
    let offset = 0;
    do {
        const page = await host.types({pattern,exact,typesOnly,offset,module});
        if (revision !== jsState.typeRevision()) throw new Error("target or debug information changed");
        for (const row of page.items) yield row;
        offset = page.next_offset;
    } while (offset != null);
}

const expressionGraphs=new WeakMap();
function dwarfType(row) {
    const {nodes,root,identity,module,standardName,buildId} = row.graph;
    const refined = buildId && identity && refinements.get(buildId + ":" + identity);
    if (refined) return refined;
    const key = identity == null ? undefined : stringify([module,identity]);
    const cached = dwarfTypes.get(key)?.deref();
    const cache = new Map();
    function node(id) {
        if (cache.has(id)) return cache.get(id);
        const info = nodes[id];
        let type;
        switch (info.kind) {
        case "void": type = voidType; break;
        case "scalar": {
            type = scalar(info.scalar);
            if (info.boolean || info.character || info.wide_character) type = descriptor({...typeInfo(type), boolean:info.boolean, char:info.character, wideCharacter:info.wide_character});
            if (info.enumerators) {
                const storage = typeInfo(type);
                const normalize = info.scalar.startsWith("i") ? BigInt.asIntN : unsignedBits;
                const enumerators = Object.fromEntries(info.enumerators.map(([name, value]) => {
                    const integer = normalize(storage.size * 8, BigInt(value));
                    return [name, storage.size === 8 ? integer : Number(integer)];
                }));
                type = descriptor({...storage, enumerators:Object.freeze(enumerators)});
            }
            break;
        }
        case "pointer": {
            const item = nodes[info.element];
            type = m.pointer(item.kind === "void" || item.kind === "scalar"
                ? node(info.element) : descriptor({kind:"lazy",getter:() => node(info.element)}));
            break;
        }
        case "array":
            type = node(info.element);
            for (const size of info.dimensions.length ? [...info.dimensions].reverse() : [undefined]) {
                type = m.array(type,size);
            }
            break;
        case "aggregate": {
            const fields = Object.create(null);
            const members = [];
            const overlaps = new Set();
            const duplicatePrefix = "duplicate DWARF member ";
            for (const {name,offset,ty,bit} of info.fields) {
                const member = node(ty);
                const underlying = typeInfo(member);
                const type = bit ? descriptor({kind:"bitfield",scalar:underlying.scalar,enumerators:underlying.enumerators,bit}) : member;
                addMember(fields,members,name,type,offset,name,duplicatePrefix);
                if (name == null && underlying.fields) {
                    promoteMembers(fields,members,overlaps,underlying,offset,duplicatePrefix);
                }
            }
            type = descriptor({kind:info.union ? "union" : "struct",name:info.name,size:info.size,align:info.align,fields,members,overlaps});
            break;
        }
        case "function":
            type = descriptor({kind:"fn",args:info.args.map(node),returns:node(info.returns),variadic:info.variadic});
            break;
        case "incomplete": type = descriptor({kind:"void",name:info.name,align:1}); break;
        case "btf_reference":
            type = dwarfType({graph:host.btfTypeById(info.id, info.source)});
            break;
        case "opaque":
            type = descriptor({kind:"opaque",name:info.name,size:info.size,align:info.align});
            break;
        }
        if(type && ["aggregate","pointer","array"].includes(info.kind)) expressionGraphs.set(type,{nodes,root:id});
        cache.set(id,type);
        return type;
    }
    const type = cached ?? node(root);
    if (standardName && !standardPreviews.has(type)) {
        const preview = standardPreview(standardName,nodes,root,node);
        if (preview) standardPreviews.set(type,preview);
    }
    if (buildId && identity && typeInfo(type).fields) dwarfIdentities.set(type,Object.freeze({buildId,identity}));
    if (cached !== undefined) return cached;
    if (key !== undefined) {
        const ref = new WeakRef(type);
        dwarfTypes.set(key,ref);
        dwarfTypeFinalizer.register(type,[key,ref]);
    }
    return type;
}

function immediateWatch(length,value) {
    return scalar("u" + length * 8).value(length === 8 ? BigInt(value) : Number(value));
}

export { expressionGraphs, dwarfRows, dwarfType, immediateWatch };
