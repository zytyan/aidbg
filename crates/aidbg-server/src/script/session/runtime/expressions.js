import { waitCall, action, host, integer, jsState, memberOffset, memberType, typeInfo, valueKeys, valueStore } from "aidbg:runtime/index";
import { currentThread, untilLocations } from "aidbg:runtime/dbg";
import { bound } from "aidbg:runtime/types";
import { makeValue } from "aidbg:runtime/value";
import { dwarfType, expressionGraphs } from "aidbg:runtime/dwarf_types";

// Only records cross the host boundary. Never invoke user accessors or pass
// the object itself to the serializer. The engine resolves names from the AST.
const active = new WeakSet();
function shapeOf(type) {
    const nodes=[], indices=new Map();
    function node(t,depth,self) {
        if(depth>40||nodes.length>=1024) throw new RangeError("binding type exceeds limits");
        const info=typeInfo(t);
        if(info.kind==="self") t=self;
        if(indices.has(t)) return indices.get(t);
        if(info.kind==="lazy"||info.littleEndian===false||typeof info.length==="function")
            throw new TypeError("binding requires a static native layout");
        const id=nodes.length;
        indices.set(t,id);
        const n={kind:info.kind,size:info.size,name:info.name};
        nodes.push(n);
        if(info.kind==="ptr"||info.kind==="array"){
            n.element=node(info.element,depth+1,self);
            if(info.kind==="array") n.count=info.length;
        } else if(info.fields){
            n.fields=Object.entries(info.fields).map(([name,k])=>{
                const field=info.members[k+memberType];
                return [name,info.members[k+memberOffset],node(field,depth+1,t),typeInfo(field).bit];
            });
        } else if(info.scalar) n.kind=info.boolean?"bool":info.scalar;
        return id;
    }
    // Reuse the graph behind DWARF proxies, including anonymous pointees.
    const graph=expressionGraphs.get(type);
    if(graph) {
        const ids=new Map();
        function copy(i,depth) {
            if(ids.has(i)) return ids.get(i);
            if(depth>40||nodes.length>=1024) throw new RangeError("binding type exceeds limits");
            const src=graph.nodes[i],id=nodes.length;
            ids.set(i,id);
            const n={kind:src.kind,size:src.size,name:src.name};
            nodes.push(n);
            if(src.kind==="aggregate"){
                n.kind=src.union?"union":"struct";
                n.fields=src.fields.filter(f=>f.name!=null).map(f=>[f.name,f.offset,copy(f.ty,depth+1),f.bit??undefined]);
            } else if(src.kind==="pointer"){
                n.kind="ptr"; n.element=copy(src.element,depth+1);
            } else if(src.kind==="array"){
                n.element=copy(src.element,depth+1);
                n.count=src.dimensions[0];
                for(let k=src.dimensions.length-1;k>0;k--) {
                    nodes.push({kind:"array",count:src.dimensions[k],element:n.element});
                    n.element=nodes.length-1;
                }
            } else if(src.kind==="scalar") n.kind=src.boolean?"bool":src.scalar;
            else n.kind="void";
            return id;
        }
        copy(graph.root,0);
    } else node(type,0);
    return nodes;
}
function input(name,value) {
    let kind;
    if (typeof value==="number") {
        if (!Number.isFinite(value)||Number.isInteger(value)&&!Number.isSafeInteger(value)) throw new RangeError("use bigint for exact integer bindings");
        kind=Number.isInteger(value)?(value>=-2147483648&&value<=2147483647?"i32":"i64"):"f64";
    } else if (typeof value==="boolean") kind="bool";
    else if (typeof value==="bigint") {
        if(value<-(1n<<63n)||value>=1n<<64n) throw new RangeError("binding exceeds 64 bits");
        kind=value>=1n<<63n?"u64":"i64";
    } else {
        const store=valueStore(value);
        if (!store) throw new TypeError("expected a scalar or TypeSystem value for $"+name);
        bound(store);
        const info=store[valueKeys.info];
        const shape=shapeOf(store[valueKeys.type]);
        kind="typed";
        const address=store[valueKeys.address];
        if (address!==undefined) return {name,kind,shape,bit:info.bit,address,value:"0"};
        const bytes=store[valueKeys.bytes];
        if(!bytes||bytes.length>8) throw new TypeError("unsupported inline binding");
        value=0n;
        for(let i=bytes.length-1;i>=0;i--) value=(value<<8n)|BigInt(bytes[i]);
        return {name,kind,shape,value:String(value)};
    }
    return {name,kind,value:String(value)};
}
function locals(reads,vars,writes) {
    if(vars===undefined) return [];
    if(vars===null||typeof vars!=="object"||host.isProxy(vars)||![Object.prototype,null].includes(Object.getPrototypeOf(vars)))
        throw new TypeError("bindings require a plain record without proxy traps");
    const out=[];
    for(const name of Object.getOwnPropertyNames(vars)){
        const d=Object.getOwnPropertyDescriptor(vars,name);
        if(!Object.hasOwn(d,"value")||["__proto__","constructor","prototype"].includes(name)) throw new TypeError("unsafe binding "+name);
        if(writes.has(name)&&!d.writable) throw new TypeError("read-only binding "+name);
        if(reads.includes(name)) out.push(input(name,d.value));
    }
    for(const name of writes) if(!Object.hasOwn(vars,name)&&!Object.isExtensible(vars)) throw new TypeError("cannot add binding "+name);
    return out;
}
export function evaluate(tid,expr,{frame=0,locals:vars}={},allow,stack) {
    const args={expr,tid,frame:integer(frame,"invalid frame index")};
    const reads=vars===undefined?[]:host.bindingKeys("whatis "+expr)[0];
    const values=locals(reads,vars,new Set());
    const [row,failure]=allow?host.evalAllowTargetCalls(args,values):host.eval(args,values);
    if(failure||row.paused) action("evalRunning",tid,undefined,undefined,stack);
    if(failure) throw new Error(failure);
    if(row.called) return waitCall().then(result => {
        action("call",tid,undefined,undefined,stack);
        return result;
    });
    return row.result;
}
export async function batch(args,vars) {
    if(vars!==undefined&&active.has(vars)) throw new Error("reentrant binding write");
    const [reads,writes]=vars===undefined?[[],[]]:host.bindingKeys(args.command);
    args.explicit=vars!==undefined;
    args.locals=locals(reads,vars,new Set(writes));
    if(vars!==undefined) active.add(vars);
    try {
        let row=host.gdb(args);
        if (row.called !== undefined) {
            const result = await waitCall();
            action("call",row.called,undefined,undefined,args.stack);
            const text = result.text;
            host.log(args.id, {kind:"fmt",text});
            return text;
        }
        let failure;
        while(row.step) {
            const [method,count,locations] = row.step;
            try {
                const thread=currentThread(args.tid);
                if (!thread) throw new Error("No active single-thread callback");
                // Use the very same methods and cancellation as TS.
                if (method==="finish") await thread.finish();
                else if (method==="step") await thread.step(count);
                else if (method==="next") await thread.next(count);
                else if (method==="until") await untilLocations(thread,locations);
                else if (method==="nexti") await thread.nexti(count);
                else if (method==="stepi") await thread.stepi(count);
                else throw new Error("Invalid controlled step");
            } catch (error) {
                failure=error;
                try { row=host.resumeGdb({abort:true,tid:args.tid}); } catch { throw error; }
                break;
            }
            row=host.resumeGdb({abort:false,tid:args.tid});
        }
        if(vars!==undefined) for(const change of row.changes){
            let value=change.value;
            if(change.graph){
                const type=dwarfType({graph:change.graph});
                const bytes=new Uint8Array(8);
                new DataView(bytes.buffer).setBigUint64(0,value,true);
                value=makeValue(type,{[valueKeys.bytes]:bytes,[valueKeys.root]:jsState.addressGeneration()});

            }
            const descriptor=Object.hasOwn(vars,change.name)?{value}:{value,enumerable:true,writable:true,configurable:true};
            Object.defineProperty(vars,change.name,descriptor);
        }
        if(failure) throw failure;
        if(row.error) throw new Error(row.error);
        return row.text;
    } finally { if(vars!==undefined) active.delete(vars); }
}
