"""
layer1/cfg_builder.py — Control Flow Graph Builder

Takes List[Instruction] → CFG (basic blocks + edges).
"""
from __future__ import annotations
from typing import Dict, List, Set
from semantic_ir import BasicBlock, CFG, Instruction, XDPAction
from layer1.insn_decoder import (
    is_jump, is_unconditional_jump, is_exit, is_call,
    jump_target, XDP_RETURN_CODES,
)


def build_cfg(instructions: List[Instruction]) -> CFG:
    """Build CFG from decoded instruction list."""
    if not instructions:
        return CFG(blocks={}, entry_block=0, exit_blocks=[], back_edges=[])

    pc_to_insn = {insn.pc: insn for insn in instructions}
    all_pcs = sorted(pc_to_insn.keys())

    # ── Step 1: Find basic block leaders ─────────────────────────────────────
    leaders: Set[int] = {all_pcs[0]}  # first instruction is always a leader

    for insn in instructions:
        if is_jump(insn):
            # The target of a jump is a leader
            target = jump_target(insn)
            if target in pc_to_insn:
                leaders.add(target)
            # The instruction after a jump (fallthrough) is a leader
            # Find the next PC after this instruction
            idx = all_pcs.index(insn.pc)
            if idx + 1 < len(all_pcs):
                leaders.add(all_pcs[idx + 1])
        elif is_exit(insn):
            idx = all_pcs.index(insn.pc)
            if idx + 1 < len(all_pcs):
                leaders.add(all_pcs[idx + 1])

    leaders_sorted = sorted(leaders)

    # ── Step 2: Build basic blocks ───────────────────────────────────────────
    blocks: Dict[int, BasicBlock] = {}
    block_id = 0
    leader_to_block: Dict[int, int] = {}  # leader PC → block_id

    for i, leader_pc in enumerate(leaders_sorted):
        next_leader_pc = leaders_sorted[i + 1] if i + 1 < len(leaders_sorted) else None
        
        block_pcs = []
        for pc in all_pcs:
            if pc < leader_pc:
                continue
            if next_leader_pc is not None and pc >= next_leader_pc:
                break
            block_pcs.append(pc)

        if not block_pcs:
            continue

        end_pc = block_pcs[-1]
        terminal_action = _get_terminal_action(pc_to_insn.get(end_pc), pc_to_insn)

        blocks[block_id] = BasicBlock(
            id=block_id,
            start_pc=leader_pc,
            end_pc=end_pc,
            instructions=block_pcs,
            successors=[],
            predecessors=[],
            terminal_action=terminal_action,
        )
        leader_to_block[leader_pc] = block_id
        block_id += 1

    # ── Step 3: Connect edges ─────────────────────────────────────────────────
    exit_blocks = []
    back_edges = []

    for bid, block in blocks.items():
        last_insn = pc_to_insn.get(block.end_pc)
        if last_insn is None:
            continue

        if is_exit(last_insn):
            exit_blocks.append(bid)
            continue

        if is_jump(last_insn) and not is_unconditional_jump(last_insn):
            # Conditional: fallthrough + taken
            target_pc = jump_target(last_insn)
            fall_idx = all_pcs.index(last_insn.pc)
            if fall_idx + 1 < len(all_pcs):
                fall_pc = all_pcs[fall_idx + 1]
                fall_bid = leader_to_block.get(fall_pc)
                if fall_bid is not None:
                    block.successors.append(fall_bid)
                    blocks[fall_bid].predecessors.append(bid)
            if target_pc in leader_to_block:
                target_bid = leader_to_block[target_pc]
                block.successors.append(target_bid)
                blocks[target_bid].predecessors.append(bid)
                # Back edge detection
                if target_pc <= block.start_pc:
                    back_edges.append((bid, target_bid))

        elif is_unconditional_jump(last_insn):
            target_pc = jump_target(last_insn)
            if target_pc in leader_to_block:
                target_bid = leader_to_block[target_pc]
                block.successors.append(target_bid)
                blocks[target_bid].predecessors.append(bid)
                if target_pc <= block.start_pc:
                    back_edges.append((bid, target_bid))

        elif is_call(last_insn):
            # Helper calls fall through
            fall_idx = all_pcs.index(last_insn.pc)
            if fall_idx + 1 < len(all_pcs):
                fall_pc = all_pcs[fall_idx + 1]
                fall_bid = leader_to_block.get(fall_pc)
                if fall_bid is not None:
                    block.successors.append(fall_bid)
                    blocks[fall_bid].predecessors.append(bid)
        else:
            # Normal instruction — falls through to next block
            fall_idx = all_pcs.index(last_insn.pc)
            if fall_idx + 1 < len(all_pcs):
                fall_pc = all_pcs[fall_idx + 1]
                fall_bid = leader_to_block.get(fall_pc)
                if fall_bid is not None and fall_bid != bid:
                    block.successors.append(fall_bid)
                    blocks[fall_bid].predecessors.append(bid)

    entry_block = leader_to_block.get(all_pcs[0], 0)

    return CFG(
        blocks=blocks,
        entry_block=entry_block,
        exit_blocks=exit_blocks,
        back_edges=back_edges,
    )


def _get_terminal_action(insn: Instruction, pc_to_insn: dict) -> XDPAction:
    """
    Determine if this block ends with a terminal XDP action.
    XDP programs return via: MOV r0, #imm; EXIT
    or: MOV r0, r<x>; EXIT
    """
    if insn is None:
        return None
    if not is_exit(insn):
        return None
    # EXIT instruction — look back for the r0 assignment
    # The previous instruction should be MOV r0, #imm
    # We can't easily trace backwards here without SSA, so we just mark as EXIT
    return None  # Will be refined by semantic extractor
