use crate::{Result, disassembly, error, regs, trace::Trace};
use capstone::{AccessType, prelude::*};

pub struct Decoded {
    pub mnemonic: String,
    pub operands: String,
    pub registers: Vec<String>,
}

pub fn decode(trace: &Trace, pc: u64) -> Result<Decoded> {
    let (mut decoder, width) = disassembly::decoder(regs::ARCH)?;
    decoder.set_detail(true).map_err(|e| error(e.to_string()))?;
    let mut bytes = vec![0; width as usize];
    let got = trace.read_code_prefix(pc, &mut bytes)?;
    let insns = decoder
        .disasm_count(&bytes[..got], pc, 1)
        .map_err(|e| error(e.to_string()))?;
    let insn = insns
        .iter()
        .next()
        .ok_or_else(|| error("could not decode instruction"))?;
    let detail = decoder
        .insn_detail(insn)
        .map_err(|e| error(e.to_string()))?;
    let mnemonic = insn.mnemonic().unwrap_or_default().to_owned();
    let mut registers = detail
        .regs_read()
        .iter()
        .filter_map(|&reg| decoder.reg_name(reg))
        .collect::<Vec<_>>();
    // Signal diagnostics only need the registers read by the instruction.
    let arch = detail.arch_detail();
    #[cfg(target_arch = "x86_64")]
    if let Some(x86) = arch.x86() {
        for op in x86.operands() {
            if let capstone::arch::x86::X86OperandType::Reg(reg) = op.op_type
                && op.access.is_some_and(AccessType::is_readable)
                && let Some(name) = decoder.reg_name(reg)
            {
                registers.push(name);
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(arm) = arch.arm64() {
        for op in arm.operands() {
            if let capstone::arch::arm64::Arm64OperandType::Reg(reg) = op.op_type
                && op.access.is_none_or(AccessType::is_readable)
                && let Some(name) = decoder.reg_name(reg)
            {
                registers.push(name);
            }
        }
    }
    Ok(Decoded { mnemonic, operands: insn.op_str().unwrap_or_default().to_owned(), registers })
}
