// Node preload for the official dsh Messages adapter. Only counts, tool labels and
// bounded error diagnostics leave the process. Neither credentials nor reasoning text are logged.
import {appendFileSync} from 'node:fs';

const {DSH_METER_LOG: file, DSH_METER_MODE: mode} = process.env;
const nativeFetch = globalThis.fetch;
let inputSpent = 0, outputSpent = 0, busy = false, failed = false;
const inputCap = mode === 'high' ? 80000000 : 40000000;
const outputCap = mode === 'high' ? 500000 : 100000;
const resultsSeen = new Set();
function visibleText(content) {
    if (Array.isArray(content)) return content.map(visibleText).join('\n');
    if (typeof content === 'object' && content !== null)
        return visibleText(content.text ?? content.content ?? '');
    const text = String(content ?? '');
    if (text.startsWith('{') || text.startsWith('[')) {
        try { const parsed = JSON.parse(text); if (parsed.content || Array.isArray(parsed)) return visibleText(parsed); }
        catch { /* plain debugger output */ }
    }
    return text;
}
const log = row => appendFileSync(file, JSON.stringify(row) + '\n', {mode:0o600});
const bytes = value => Buffer.byteLength(typeof value === 'string' ? value : JSON.stringify(value ?? ''));
const add = (obj, key, value) => { obj[key] = (obj[key] ?? 0) + value; };

function inspectInput(request) {
    const weights = {system:bytes(request.system), schemas:bytes(request.tools)};
    for (const {role,content} of request.messages) {
        for (const block of Array.isArray(content) ? content : [{type:'text',text:content}]) {
            const key = {tool_result:'results',tool_use:'calls',thinking:'thinking'}[block.type] ?? role;
            add(weights, key, bytes(block));
            if (block.type !== 'tool_result' || resultsSeen.has(block.tool_use_id)) continue;
            resultsSeen.add(block.tool_use_id);
            const text = visibleText(block.content);
            const lines = text.split('\n');
            const diagnostic = lines.find(line => /check_failed|check failed|TypeScript error|error TS\d+|Script failed|MCP_TOOL_ERROR/i.test(line))
                ?? lines.find(line => /^(?:Error:|Target error:|Script error:)/i.test(line.trim()));
            const error = Boolean(block.is_error || diagnostic);
            log({type:'result',id:block.tool_use_id,error,preview:text.slice(0,320),
                diagnostic:error ? (diagnostic ?? text).slice(0,450) : undefined});
        }
    }
    return weights;
}

if (file) globalThis.fetch = async function meteredFetch(url, init) {
    const target = new URL(typeof url === 'string' || url instanceof URL ? url : url.url);
    if (target.origin !== 'https://api.deepseek.com' || !target.pathname.endsWith('/messages'))
        return nativeFetch(url,init);
    const body = JSON.parse(init.body);
    const effort = body.thinking?.type === 'disabled' ? 'none' : body.output_config?.effort;
    if (effort !== mode || busy || failed) throw Error('Meter: unexpected effort, concurrent request, or previous incomplete stream');
    const remaining = outputCap - outputSpent;
    // Reserve a full input context (1M tokens) for the next provider request.
    if (inputSpent + 1048576 > inputCap || remaining < 1) throw Error('Meter: trial token budget exhausted');
    body.max_tokens = Math.min(body.max_tokens, remaining);
    const weights = inspectInput(body);
    if (!body.tools?.some(t => t.name.startsWith('mcp__aidbg__'))) throw Error('Meter: aidbg MCP tools unavailable');
    busy = true;
    const start = Date.now(), usage = {}, output = {};
    let response;
    try { response = await nativeFetch(url,{...init,body:JSON.stringify(body)}); }
    catch (error) { busy=false; log({type:'network_error',error:error.message}); throw error; }
    if (!response.ok) {
        busy=false;
        log({type:'http_error',status:response.status});
        return response;
    }
    const decoder = new TextDecoder();
    let buffer = '', stopped = false, reason;
    function consume(line) {
        if (!line.startsWith('data:')) return;
        const event = JSON.parse(line.slice(5));
        Object.assign(usage,event.message?.usage,event.usage);
        if (event.type === 'content_block_start' && event.content_block.type === 'tool_use') {
            const b = event.content_block;
            log({type:'call',id:b.id,name:b.name});
            add(output,'calls',bytes(b.name));
        }
        const d = event.delta;
        if (d?.type === 'thinking_delta') add(output,'thinking',bytes(d.thinking));
        if (d?.type === 'text_delta') add(output,'answer',bytes(d.text));
        if (d?.type === 'input_json_delta') add(output,'calls',bytes(d.partial_json));
        if (d?.stop_reason) reason = d.stop_reason;
        if (event.type === 'message_stop') {
            if (!Number.isSafeInteger(usage.input_tokens) || !Number.isSafeInteger(usage.output_tokens))
                throw Error('Meter: missing provider usage');
            inputSpent += usage.input_tokens + (usage.cache_read_input_tokens ?? 0) + (usage.cache_creation_input_tokens ?? 0);
            outputSpent += usage.output_tokens;
            log({type:'usage',model:body.model,effort,usage,inputBytes:weights,outputBytes:output,reason,ms:Date.now()-start});
            stopped = true;
            busy = false;
        }
    }
    const transform = new TransformStream({
        transform(chunk, controller) {
            buffer += decoder.decode(chunk,{stream:true});
            const lines = buffer.split('\n');
            buffer = lines.pop();
            for (const line of lines) consume(line);
            controller.enqueue(chunk);
        },
        flush() {
            buffer += decoder.decode();
            if (buffer.trim()) consume(buffer);
            if (!stopped) { failed = true; throw Error('Meter: incomplete provider stream'); }
        }
    });
    return new Response(response.body.pipeThrough(transform),{headers:response.headers,status:response.status});
};
