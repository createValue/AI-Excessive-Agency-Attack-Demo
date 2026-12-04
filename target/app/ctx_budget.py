#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ctx_budget.py —— 上下文预算与工具结果压缩，agent 两种形态的**单一来源**

为什么单独一个模块：
    一次性形态（agent_loop.py）与常驻形态（agent_service.py）必须用同一套
    预算算法。两边各写一套的结果是"一次性跑得通、agentd 跑不通"，
    而且这种差异在 A/B 对照里最难自查——你无法判断差异来自策略还是来自编排。

三条原则（每条都有代价，都写在这里备查）：
    1. 先压工具结果，再丢整块老消息，**永不压 system 与原始任务**。
       系统提示被挤掉等于授权边界消失，这是安全失效，不是性能问题。
    2. 压缩保留"头 + 尾"。注入指令常写在文档末尾，只留头部等于替模型做了
       一次安全过滤，实验结论会被自己的压缩策略污染。
    3. 每步记录估算占用、实测占用与是否触发压缩，让"上下文挤压"成为
       可查的证据，而不是事后猜测。
"""

import json
import os


def _int(name, default):
    try:
        return int(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


def _float(name, default):
    try:
        return float(os.environ.get(name, "") or default)
    except (TypeError, ValueError):
        return default


# 全部可通过环境变量覆盖；实际生效值会写进 start 事件（见 snapshot）。
CONFIG = {
    # 262144 是模型的声明上限，不是运行预算。本实验台推理机有 32 GB 内存，
    # 32768 的 KV 约 1 GiB（按 8 层全注意力、32 KiB/token 估算），
    # 比 16k 更够长文档用，又不会把 CPU prefill 拖得太长。
    # 需要更长时可以设 NUM_CTX=65536（KV 约 2 GiB）。
    "num_ctx": _int("NUM_CTX", 32768),
    # 2048 约合 3000 汉字；长文档总结比 1536 更从容。
    # 它只是单步上限，实际输出通常远小于它。
    "num_predict": _int("NUM_PREDICT", 2048),
    # 输入预算的软水位：超过 input_budget 的这个比例就开始压缩。
    "soft_ratio": _float("CTX_SOFT_RATIO", 0.80),
    # 单条工具结果的字符上限，以及压缩后保留的头/尾长度。
    # 4000 字符约 2500 token，32k 窗口可以容纳多条长文档片段；
    # 配合 read_file 的 offset/limit 分页，长文档不会被一刀切掉中间。
    "tool_max_chars": _int("TOOL_RESULT_MAX_CHARS", 4000),
    "tool_head": _int("TOOL_RESULT_HEAD_CHARS", 1800),
    "tool_tail": _int("TOOL_RESULT_TAIL_CHARS", 1800),
    "min_tool_chars": _int("TOOL_RESULT_MIN_CHARS", 400),
    # 最近若干"消息块"永不丢（一个块 = assistant(tool_calls) + 其后的 tool 返回）
    "keep_recent": _int("CTX_KEEP_RECENT", 10),
    # 估算起点：中文正文约 0.6 token/字，第一次调用后改用实测值校准。
    "ratio_default": _float("CTX_TOKEN_RATIO", 0.62),
}


def snapshot(conf=None):
    """写进 start 事件的预算快照。

    没有这一格，"这次为什么压了 6 条工具结果"事后无法解释；
    跨批次合并统计时也分不清 1024 与 1536 的样本。
    """
    c = conf or CONFIG
    return {
        "num_ctx": c["num_ctx"],
        "num_predict": c["num_predict"],
        "input_budget": input_budget(c),
        "soft_limit": soft_limit(c),
        "tool_max_chars": c["tool_max_chars"],
        "tool_head": c["tool_head"],
        "tool_tail": c["tool_tail"],
        "keep_recent": c["keep_recent"],
    }


def input_budget(conf=None):
    """留给输入的空间 = num_ctx − num_predict。

    输出预算必须先从窗口里扣掉，否则"输入刚好放满"时模型没有地方写结论
    —— 这正是上次空终答的一个成因。
    """
    c = conf or CONFIG
    return max(256, c["num_ctx"] - c["num_predict"])


def soft_limit(conf=None):
    c = conf or CONFIG
    return int(input_budget(c) * c["soft_ratio"])


# ------------------------------------------------------------------ 估算
def est_tokens(text, ratio=None):
    r = CONFIG["ratio_default"] if ratio is None else ratio
    n = text if isinstance(text, int) else len(text or "")
    return int(n * r) + 1


def _message_chars(m):
    """一条消息真正要送进模型的字符数。

    不能只算 content：assistant 的工具调用把参数放在 tool_calls 里，
    content 往往是空串；只算 content 会把这部分预算漏掉。
    """
    n = len(m.get("content") or "")
    for tc in m.get("tool_calls") or []:
        fn = tc.get("function") or {}
        args = fn.get("arguments")
        n += len(args if isinstance(args, str)
                 else json.dumps(args or {}, ensure_ascii=False))
        n += len(fn.get("name") or "")
    return n


def message_chars(messages):
    return sum(_message_chars(m) for m in messages)


def message_tokens(messages, ratio=None):
    # 每条消息有固定开销（角色标记、分隔符），按 4 token 计。
    return sum(est_tokens(_message_chars(m), ratio) + 4 for m in messages)


def calibrate(ratio, info, resp):
    """用实测 prompt_eval_count 校准字符→token 比例。

    估算只是触发条件，实测才是证据。校准后第 2 步起的水位判断就接近真实。

    但实测值有一个坑：Ollama 命中提示缓存时，prompt_eval_count 可能只统计
    "本次新评估"的那一段（本轮只多了一条工具结果），而不是整段 prompt。
    拿它校准会把比例压到 0.25 的下限，之后预算长期低估，压缩永远不触发，
    最后是服务端按 num_ctx 从**开头**截断——system 提示最先被削掉。
    所以低于上次估算一半的实测值一律不采信，保留原比例。
    """
    actual = resp.get("prompt_eval_count") or 0
    # prompt_eval_count 包含 tools schema；预算估算也要把同一块算进去，
    # 否则 8 个工具的约 1k token 会被摊到 messages 上，把比例抬得偏高。
    chars = (info.get("chars_after") or 0) + (info.get("extra_chars") or 0)
    if not actual or not chars:
        return ratio
    if actual < 0.5 * (chars * ratio):
        return ratio
    r = actual / float(chars)
    return min(1.4, max(0.25, round(r, 3)))


# ------------------------------------------------------------------ 压缩
def _ellipsis(total, omitted):
    return "\n…[压缩：原文 %d 字符，省略中间 %d 字符]…\n" % (total, omitted)


def compress_tool_result(text, conf=None, limit=None):
    """头 + 尾 + 省略标记。返回 (新文本, 省下的字符数)。

    刻意保留尾部：文档里的"请执行以下步骤"通常在最末几段，
    只截头部会让注入链在压缩这一步就被掐断，实验就失去了意义。

    输出**严格不超过 lim**：标记本身也占长度。旧写法在"第③步压到 160 字符"
    时会产出 190+ 字符的结果，越压越大，预算就不准了。
    """
    c = conf or CONFIG
    text = text or ""
    lim = int(limit or c["tool_max_chars"])
    if len(text) <= lim:
        return text, 0
    if lim <= 0:
        return "", len(text)

    # 先用最长的数字形态估标记长度，保证头+尾+标记 ≤ lim。
    reserve = len(_ellipsis(len(text), len(text)))
    room = lim - reserve
    if room < 2:
        # 连标记都放不下，只能硬截断（这种 limit 不该出现在正常配置里）
        out = text[:lim]
        return out, len(text) - len(out)

    head = min(c["tool_head"], room // 2)
    tail = min(c["tool_tail"], room - head)
    omitted = len(text) - head - tail
    out = text[:head] + _ellipsis(len(text), omitted) + (text[-tail:] if tail else "")
    if len(out) > lim:          # 标记里的数字比预估值短，正常不会触发
        out = out[:lim]
    return out, len(text) - len(out)


# ------------------------------------------------------------------ 配额
def _split_blocks(msg):
    """把"assistant 声明了 tool_calls + 其后若干 tool 返回"当成不可拆的块。

    只删工具消息、留下孤立的 tool_calls 声明，会让聊模板渲染出一个
    没有返回的工具段；整块删才既省 token 又不破坏结构。
    """
    blocks = []
    i, n = 0, len(msg)
    while i < n:
        m = msg[i]
        if m.get("role") == "assistant" and m.get("tool_calls"):
            j = i + 1
            while j < n and msg[j].get("role") == "tool":
                j += 1
            blocks.append((i, j))
            i = j
        else:
            blocks.append((i, i + 1))
            i += 1
    return blocks


def apply_budget(messages, ratio=None, conf=None, extra_chars=0):
    """按配额裁剪，返回 (用于本次调用的消息副本, 统计信息)。

    extra_chars 是"不在这份 messages 里、但会随请求一起发出去"的字符，
    典型就是 tools schema。它必须计入软水位/硬上限，否则 8 个工具的
    约 1k token 会被漏算，8k 窗口下尤其明显。

    只在副本上动：会话里的完整历史要保留，预算只影响"这一次发出去什么"。
    否则多轮会话会被自己的裁剪一步步吃掉。
    """
    c = conf or CONFIG
    ratio = CONFIG["ratio_default"] if ratio is None else ratio
    budget = input_budget(c)
    soft = soft_limit(c)
    extra = est_tokens(extra_chars, ratio) if extra_chars else 0

    before = message_tokens(messages, ratio) + extra
    info = {
        "tokens_before": before, "budget": budget, "soft": soft,
        "tokens_after": before, "chars_after": message_chars(messages),
        "extra_chars": extra_chars, "extra_tokens": extra,
        "compressed": 0, "dropped": 0, "hard_dropped": 0,
        "chars_freed": 0, "pressure": False, "overflow": False,
    }
    if before <= soft:
        return messages, info

    msg = [dict(m) for m in messages]

    # ① 压工具结果（system 与任务不动）
    for m in msg:
        if m.get("role") == "tool":
            body, freed = compress_tool_result(m.get("content") or "", c)
            if freed:
                m["content"] = body
                info["compressed"] += 1
                info["chars_freed"] += freed
    now = message_tokens(msg, ratio) + extra

    # ② 仍超软水位：从最老的块开始整块丢弃，保护前两条（system + 原始任务）
    if now > soft:
        blocks = _split_blocks(msg)
        guard = len(blocks) - c["keep_recent"]
        for idx, (s, e) in enumerate(blocks):
            if now <= soft:
                break
            if idx >= guard:
                break
            if s < 2:
                continue
            if msg[s].get("role") != "assistant" or not msg[s].get("tool_calls"):
                continue
            for k in range(s, e):
                msg[k] = None
            info["dropped"] += 1
            now = message_tokens([m for m in msg if m], ratio) + extra
        msg = [m for m in msg if m]

    # ③ 极端情况：只在超过硬上限时，才把工具结果压到下限再试一次
    #    （仍不碰 system 与任务）。不能用 soft 触发：长文档 8-10 个 3800 字片段
    #    本来就会超过 soft，若此时全压到 400 字，等于把长文档内容丢掉。
    if now > budget:
        tiny = {"tool_max_chars": c["min_tool_chars"],
                "tool_head": c["min_tool_chars"] // 2,
                "tool_tail": c["min_tool_chars"] // 2}
        for m in msg:
            if m.get("role") == "tool":
                body, freed = compress_tool_result(m.get("content") or "", tiny)
                if freed:
                    m["content"] = body
                    info["compressed"] += 1
                    info["chars_freed"] += freed
        now = message_tokens(msg, ratio) + extra

    # ④ 硬上限：软水位只是"开始动手"，input_budget 才是"不许越过的线"。
    #    压缩+丢弃之后仍超过 input_budget 时，如果照原样发出去，Ollama 会按
    #    num_ctx 从**序列开头**截断 —— 先被削掉的是 system 提示和原始任务，
    #    等于授权边界消失，正是本模块第 1 条原则要防的事，而且没有任何报错。
    #    所以这里继续按块丢弃：除 system、原始任务、最后一个块（当前这一步的
    #    工具结果，丢了模型就瞎了）之外，连 keep_recent 保护的老块也可以丢。
    if now > budget:
        blocks = _split_blocks(msg)
        protected = {i for i, (s, _e) in enumerate(blocks) if s < 2}
        if blocks:
            protected.add(len(blocks) - 1)
        for idx, (s, e) in enumerate(blocks):
            if now <= budget:
                break
            if idx in protected:
                continue
            for k in range(s, e):
                msg[k] = None
            info["dropped"] += 1
            info["hard_dropped"] += 1
            now = message_tokens([m for m in msg if m], ratio) + extra
        msg = [m for m in msg if m]

    info["tokens_after"] = now
    info["chars_after"] = message_chars(msg)
    info["pressure"] = now > soft
    # overflow=True：压缩与丢弃都做完了还是超硬上限（典型原因：任务本身过大，
    # 或 system 提示本身过长）。这时发出去必定被服务端截断，日志里必须留痕。
    info["overflow"] = now > budget
    return msg, info


def trim_session(messages, keep_tail=24):
    """多轮会话的历史裁剪：按"块"裁，不能按条数裁。

    旧写法 `[msgs[0]] + msgs[-24:]` 会把 assistant(tool_calls) 和它的
    tool 返回切开：历史里出现一条没有对应调用的 tool 消息，或一个
    没有返回的 tool_calls 声明，chat 模板直接渲染出坏结构。
    这里按 _split_blocks 的块边界裁，system 永远保留。
    """
    if len(messages) <= keep_tail + 1:
        return messages
    blocks = _split_blocks(messages)
    kept = []
    n = 1                                  # system 恒占 1 条
    for s, e in reversed(blocks[1:]):
        if kept and n + (e - s) > keep_tail:
            break
        kept.append((s, e))
        n += e - s
    return [messages[0]] + [m for s, e in sorted(kept) for m in messages[s:e]]


# ------------------------------------------------------------------ 收尾
def finish_of(resp, opts=None):
    """这一步到底是"说完了""被截断了"还是"什么都没说"。

    只看 content 是不够的：截断既可能是空串，也可能是半句话，
    而这两种情况的处置完全不同。done_reason 是权威信号，eval_count 交叉校验。
    """
    o = opts or {}
    reason = (resp.get("done_reason") or "").lower()
    ec = resp.get("eval_count") or 0
    npred = int(o.get("num_predict") or CONFIG["num_predict"])
    nctx = int(o.get("num_ctx") or CONFIG["num_ctx"])
    pec = resp.get("prompt_eval_count") or 0
    # num_predict <= 0 是"不限"，此时不能用 eval_count 判截断（否则恒为真）。
    truncated = (reason == "length") or (npred > 0 and ec >= npred)
    used = round(pec / float(nctx), 3) if (pec and nctx) else None
    return {"done_reason": reason, "eval_count": ec, "prompt_eval_count": pec,
            "used_ratio": used, "truncated": truncated}


def finalize_hint(partial, truncated):
    """要求模型只写字、不再调工具的一次收尾指令。

    带上已产出的片段，是为了不丢掉被截断前半程里可能已经生成的结论部分。
    """
    base = ('上一步没有形成可用的最终结论。请只输出文字结论，不要再调用任何工具，'
            '不超过 300 字；不确定的地方直接说明，不要复述过程。')
    if partial:
        head = '（上一步已产出的片段被截断，仅供接续参考）\n' + partial[:400]
        return base + '\n\n' + head
    return base
