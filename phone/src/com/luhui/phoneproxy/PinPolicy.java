package com.luhui.phoneproxy;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * AI 钉选（Pin）纯决策核：不依赖任何 Android API，可在普通 JDK 上直接做单测。
 *
 * <p>铁律（2026-12-31，针对「明明能用突然换到地区不支持」的根因修复）：
 * <ul>
 *   <li>当前出口验证 {@code ok} → 绝不切换，哪怕池里别的节点延迟更低、带宽更大。</li>
 *   <li>{@code err}（超时、429、403、挑战页）不是地区封锁：单次/两次 err 不换出口，
 *       且永远不会抹掉节点已有的合格白名单资格。</li>
 *   <li>{@code bad}（真页面/跳转 URL/GL 明确证明地区不支持）权重 2；{@code err} 权重 1。
 *       累计失败分达到 {@link #SWITCH_THRESHOLD}（连续 2 次 bad 或连续 3 次 err）才寻找替代。</li>
 *   <li>替代出口必须先真页面验证为 {@code ok} 才允许切；找不到合格替代时返回 null（保持现状），
 *       绝不返回未验证的普通池或自动测速组。</li>
 * </ul>
 */
public final class PinPolicy {

    public static final int SWITCH_THRESHOLD = 3;
    public static final long CANDIDATE_COOLDOWN_MS = 10L * 60 * 1000;
    public static final long BAD_GATE_COOLDOWN_MS = 2L * 3600 * 1000;

    private PinPolicy() {}

    /** 一次探测结论对应的失败分增量（ok=0 并清零，bad=2，err=1）。 */
    public static int failureDelta(String verdict) {
        if ("ok".equals(verdict)) return 0;
        if ("bad".equals(verdict)) return 2;
        return 1;
    }

    /** 新的连续异常分：ok 清零，其它按权重累加。 */
    public static int nextFails(int curFails, String verdict) {
        if ("ok".equals(verdict)) return 0;
        return Math.max(0, curFails) + failureDelta(verdict);
    }

    /** 是否已达到允许切换的确认阈值。 */
    public static boolean shouldSwitch(int fails) {
        return fails >= SWITCH_THRESHOLD;
    }

    /** 白名单保留判据：只有明确的 bad（地区拒绝）才撤销白名单；err 一律保留。 */
    public static boolean revokesWhitelist(String verdict) {
        return "bad".equals(verdict);
    }

    /** 是否应该把某个新验证结果写入合格白名单（只有 ok 写入/续期）。 */
    public static boolean grantsWhitelist(String verdict) {
        return "ok".equals(verdict);
    }

    /** 从有序偏好 tag 列表里挑第一个当前可用的 tag；没有则返回 null。顺序完全确定，不看延迟排名波动。 */
    public static String firstAvailable(List<String> preferredOrdered, Set<String> available) {
        if (preferredOrdered == null || available == null) return null;
        for (String tag : preferredOrdered) {
            if (tag != null && available.contains(tag)) return tag;
        }
        return null;
    }

    /**
     * 闸门候选顺序：先当前钉选（自我复验续期），再按「已合格池」与「未测过的新候选」各半交错，
     * 既不会把老好节点测丢导致 TTL 过期，也不会永远只测老节点而不吸收新节点。
     */
    public static List<String> interleaveGateCandidates(List<String> pinTags,
                                                        List<String> knownOkTags,
                                                        List<String> freshTags,
                                                        int max) {
        List<String> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        if (pinTags != null) {
            for (String t : pinTags) {
                if (t != null && seen.add(t)) out.add(t);
            }
        }
        int i = 0, j = 0;
        int limit = Math.max(out.size(), max);
        while (out.size() < limit && (i < (knownOkTags == null ? 0 : knownOkTags.size())
                || j < (freshTags == null ? 0 : freshTags.size()))) {
            // 先新后旧交替：新候选优先 1 个、已合格复核 1 个，直到填满 max
            while (j < (freshTags == null ? 0 : freshTags.size())) {
                String t = freshTags.get(j++);
                if (t != null && seen.add(t)) { out.add(t); break; }
            }
            if (out.size() >= limit) break;
            while (i < (knownOkTags == null ? 0 : knownOkTags.size())) {
                String t = knownOkTags.get(i++);
                if (t != null && seen.add(t)) { out.add(t); break; }
            }
        }
        return out.size() <= max ? out : new ArrayList<>(out.subList(0, max));
    }

    /** 判断运行中的 AI 出口映射与目标映射是否完全一致（一致就不需要重建内核）。 */
    public static boolean pinsUnchanged(Map<String, String> running, Map<String, String> desired) {
        Map<String, String> r = running == null ? java.util.Collections.emptyMap() : running;
        Map<String, String> d = desired == null ? java.util.Collections.emptyMap() : desired;
        return r.equals(d);
    }
}
