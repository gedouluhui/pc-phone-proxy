package com.luhui.phoneproxy;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import org.json.JSONArray;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** v2：一键启动 + 节点池选择/测速 + 导入（剪贴板/订阅）+ 实时流量。 */
public class MainActivity extends Activity implements ProxyVpnService.Listener {

    private static final int REQ_VPN = 100;
    private static final int REQ_NOTIF = 101;

    private TextView status;
    private TextView traffic;
    private TextView logView;
    private Button button;
    private Button measureBtn;
    private Button gateBtn;
    private Button importBtn;
    private Spinner spinner;
    private EditText searchInput;
    private Spinner filterSpinner;
    private Button favoriteButton;
    private TextView statusPill;
    private TextView nodeCountBadge;

    // 商用级设计系统色板（与图标 #2B5CE6 一致的品牌色）
    private int bgColorValue, surfaceColor, surfaceAltColor, strokeColor;
    private int textPrimaryColor, textSecondaryColor, textMutedColor;
    private int brandColor, brandPressedColor, brandTonalColor, brandOnTonalColor;
    private int successColor, successBgColor, warnColor, warnBgColor, dangerColor, dangerBgColor;
    private int logBgColor, logTextColor;

    private ArrayAdapter<String> nodeAdapter;
    private final List<String> nodeLabels = new ArrayList<>();
    private final List<String> nodeTags = new ArrayList<>();
    private final List<ConfigBuilder.Node> nodeList = new ArrayList<>();
    private final List<ConfigBuilder.Node> allNodes = new ArrayList<>();
    private final Set<String> favoriteKeys = new HashSet<>();
    private volatile boolean labelRefreshPending = false;
    private boolean changingFilter = false;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final StringBuilder logBuf = new StringBuilder();
    private String pendingNode = "auto";
    private String appliedSelection = "auto";
    private int gateOk = 0;
    private int gateTotal = 0;
    private boolean populating = false;
    private boolean emptyHinted = false;
    private TaskControl importControl;
    private int secondaryColor;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        boolean dark = (getResources().getConfiguration().uiMode
                & android.content.res.Configuration.UI_MODE_NIGHT_MASK)
                == android.content.res.Configuration.UI_MODE_NIGHT_YES;
        initPalette(dark);
        applyWindowChrome(dark);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(bgColorValue);
        root.setPadding(dp(16), dp(18), dp(16), dp(12));

        // ---- 顶部品牌栏：图标 + 名称/副标题 + 版本胶囊 ----
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        ImageView logo = new ImageView(this);
        logo.setImageResource(getResources().getIdentifier("ic_launcher", "mipmap", getPackageName()));
        logo.setBackground(bordered(brandColor, brandColor, 15f));
        logo.setPadding(dp(2), dp(2), dp(2), dp(2));
        header.addView(logo, new LinearLayout.LayoutParams(dp(44), dp(44)));

        LinearLayout brandText = new LinearLayout(this);
        brandText.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams btlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        btlp.leftMargin = dp(12);
        brandText.setLayoutParams(btlp);

        TextView title = new TextView(this);
        title.setText("手机代理");
        title.setTextSize(21);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(textPrimaryColor);
        brandText.addView(title);

        TextView sub = new TextView(this);
        sub.setText("免费节点 · 真页面 AI 选线 · 国内直连");
        sub.setTextSize(12);
        sub.setTextColor(textMutedColor);
        sub.setPadding(0, dp(2), 0, 0);
        brandText.addView(sub);
        header.addView(brandText);

        TextView verChip = new TextView(this);
        verChip.setText("v" + appVersionName());
        verChip.setTextSize(11);
        verChip.setTypeface(null, Typeface.BOLD);
        verChip.setTextColor(brandOnTonalColor);
        verChip.setBackground(box(brandTonalColor, 20f));
        verChip.setPadding(dp(10), dp(5), dp(10), dp(5));
        header.addView(verChip);
        root.addView(header);

        // ---- 主连接卡片：状态胶囊 + 主状态 + 实时流量 + 主按钮 ----
        LinearLayout hero = card(22f, 18, 18);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        hlp.topMargin = dp(12);
        hero.setLayoutParams(hlp);

        LinearLayout heroTop = new LinearLayout(this);
        heroTop.setOrientation(LinearLayout.HORIZONTAL);
        heroTop.setGravity(Gravity.CENTER_VERTICAL);

        statusPill = new TextView(this);
        statusPill.setTextSize(12);
        statusPill.setTypeface(null, Typeface.BOLD);
        statusPill.setPadding(dp(10), dp(4), dp(10), dp(4));
        heroTop.addView(statusPill);

        View spacer = new View(this);
        heroTop.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1f));

        TextView autoTag = new TextView(this);
        autoTag.setText("自动维护已开启");
        autoTag.setTextSize(11);
        autoTag.setTextColor(textMutedColor);
        heroTop.addView(autoTag);
        hero.addView(heroTop);

        status = new TextView(this);
        status.setTextSize(19);
        status.setTypeface(null, Typeface.BOLD);
        status.setTextColor(textPrimaryColor);
        status.setMaxLines(2);
        status.setEllipsize(TextUtils.TruncateAt.END);
        status.setPadding(0, dp(12), 0, 0);
        hero.addView(status);

        traffic = new TextView(this);
        traffic.setTextSize(13);
        traffic.setTextColor(brandColor);
        traffic.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        traffic.setPadding(0, dp(6), 0, 0);
        traffic.setText("");
        hero.addView(traffic);

        button = new Button(this);
        button.setTextSize(16);
        button.setTypeface(null, Typeface.BOLD);
        button.setAllCaps(false);
        button.setElevation(0);
        button.setMinHeight(0);
        button.setMinimumHeight(0);
        button.setContentDescription("连接或断开代理");
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        bp.topMargin = dp(14);
        button.setLayoutParams(bp);
        button.setOnClickListener(v -> onButton());
        hero.addView(button);
        root.addView(hero);

        // ---- 三枚次级功能按钮（卡片式描边胶囊） ----
        LinearLayout tools = new LinearLayout(this);
        tools.setOrientation(LinearLayout.HORIZONTAL);
        tools.setPadding(0, dp(12), 0, 0);

        measureBtn = makeSecondaryButton("测速", 13.5f);
        measureBtn.setOnClickListener(v -> {
            appendLog("开始测速…");
            Intent i = new Intent(this, ProxyVpnService.class)
                    .setAction(ProxyVpnService.ACTION_MEASURE);
            startServiceSafely(i);
        });
        LinearLayout.LayoutParams mp = new LinearLayout.LayoutParams(0, dp(48), 1f);
        mp.rightMargin = dp(8);
        tools.addView(measureBtn, mp);

        gateBtn = makeSecondaryButton("AI 闸门", 13.5f);
        gateBtn.setOnClickListener(v -> {
            gateOk = 0;
            gateTotal = 0;
            gateBtn.setText("验证中…");
            appendLog("验证 AI 地区出口（ChatGPT / Claude / Gemini 真页面）…");
            toast("开始验证，自动分批测真页面");
            Intent i = new Intent(this, ProxyVpnService.class)
                    .setAction(ProxyVpnService.ACTION_GATE);
            startServiceSafely(i);
        });
        LinearLayout.LayoutParams gp = new LinearLayout.LayoutParams(0, dp(48), 1f);
        gp.rightMargin = dp(8);
        tools.addView(gateBtn, gp);

        importBtn = makeSecondaryButton("导入节点 / 订阅", 12.5f);
        importBtn.setMaxLines(2);
        importBtn.setGravity(Gravity.CENTER);
        importBtn.setLineSpacing(0, 1.0f);
        importBtn.setOnClickListener(v -> showImportDialog());
        tools.addView(importBtn, new LinearLayout.LayoutParams(0, dp(48), 1f));

        for (int i = 0; i < tools.getChildCount(); i++) {
            tools.getChildAt(i).setMinimumHeight(dp(48));
            tools.getChildAt(i).setContentDescription(((Button) tools.getChildAt(i)).getText());
        }
        root.addView(tools);

        // ---- 节点选择卡片 ----
        LinearLayout nodeCard = card(20f, 16, 14);
        LinearLayout.LayoutParams ncLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        ncLp.topMargin = dp(12);
        nodeCard.setLayoutParams(ncLp);

        LinearLayout nodeHead = new LinearLayout(this);
        nodeHead.setOrientation(LinearLayout.HORIZONTAL);
        nodeHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView nodeLabel = new TextView(this);
        nodeLabel.setText("节点选择");
        nodeLabel.setTextSize(14);
        nodeLabel.setTypeface(null, Typeface.BOLD);
        nodeLabel.setTextColor(textPrimaryColor);
        nodeHead.addView(nodeLabel);

        View ns = new View(this);
        nodeHead.addView(ns, new LinearLayout.LayoutParams(0, 1, 1f));
        nodeCountBadge = new TextView(this);
        nodeCountBadge.setTextSize(11);
        nodeCountBadge.setTextColor(textMutedColor);
        nodeCountBadge.setBackground(box(surfaceAltColor, 14f));
        nodeCountBadge.setPadding(dp(8), dp(3), dp(8), dp(3));
        nodeHead.addView(nodeCountBadge);
        nodeCard.addView(nodeHead);

        LinearLayout spBox = new LinearLayout(this);
        spBox.setOrientation(LinearLayout.HORIZONTAL);
        spBox.setGravity(Gravity.CENTER_VERTICAL);
        spBox.setBackground(bordered(surfaceAltColor, strokeColor, 12f));

        spinner = new Spinner(this);
        spinner.setContentDescription("选择代理节点");
        spinner.setBackgroundColor(Color.TRANSPARENT);
        spinner.setPopupBackgroundDrawable(strokeBorderDrawable(surfaceColor, strokeColor, 14f));
        spinner.setMinimumHeight(dp(46));
        spinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) {
                if (changingFilter || populating || pos < 0 || pos >= nodeTags.size()) return;
                pendingNode = nodeTags.get(pos);
                updateFavoriteButton();
                if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING
                        && !pendingNode.equals(appliedSelection)) {
                    appendLog("切换到 " + (pendingNode.equals("auto") ? "自动选线" : pendingNode) + " …");
                    applyStart(pendingNode);
                }
            }
            @Override public void onNothingSelected(AdapterView<?> p) {}
        });
        spBox.addView(spinner, new LinearLayout.LayoutParams(0, dp(46), 1f));
        TextView chev = makeChevron();
        spBox.addView(chev, new LinearLayout.LayoutParams(dp(34), dp(46)));
        spBox.setOnClickListener(v -> spinner.performClick());
        LinearLayout.LayoutParams splp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(46));
        splp.topMargin = dp(10);
        nodeCard.addView(spBox, splp);

        searchInput = new EditText(this);
        searchInput.setHint("搜索节点 / 地区 / 协议");
        searchInput.setSingleLine(true);
        searchInput.setTextSize(13);
        searchInput.setTextColor(textPrimaryColor);
        searchInput.setHintTextColor(textMutedColor);
        searchInput.setBackground(bordered(surfaceAltColor, strokeColor, 12f));
        searchInput.setPadding(dp(12), 0, dp(12), 0);
        searchInput.setContentDescription("搜索节点");
        searchInput.setMinimumHeight(dp(44));
        searchInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { rebuildSpinner(); }
        });
        LinearLayout.LayoutParams silp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(44));
        silp.topMargin = dp(8);
        nodeCard.addView(searchInput, silp);

        LinearLayout filterRow = new LinearLayout(this);
        filterRow.setOrientation(LinearLayout.HORIZONTAL);
        filterRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams frlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(44));
        frlp.topMargin = dp(8);
        filterRow.setLayoutParams(frlp);

        LinearLayout fsBox = new LinearLayout(this);
        fsBox.setOrientation(LinearLayout.HORIZONTAL);
        fsBox.setGravity(Gravity.CENTER_VERTICAL);
        fsBox.setBackground(bordered(surfaceAltColor, strokeColor, 12f));
        filterSpinner = new Spinner(this);
        filterSpinner.setAdapter(makeAdapter(new String[]{"全部", "收藏", "VLESS", "VMess", "Trojan", "Shadowsocks", "Hysteria2"}));
        filterSpinner.setContentDescription("按协议或收藏筛选节点");
        filterSpinner.setBackgroundColor(Color.TRANSPARENT);
        filterSpinner.setPopupBackgroundDrawable(strokeBorderDrawable(surfaceColor, strokeColor, 14f));
        filterSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (!changingFilter && !populating) rebuildSpinner();
            }
            @Override public void onNothingSelected(AdapterView<?> parent) {}
        });
        fsBox.addView(filterSpinner, new LinearLayout.LayoutParams(0, dp(44), 1f));
        fsBox.addView(makeChevron(), new LinearLayout.LayoutParams(dp(30), dp(44)));
        fsBox.setOnClickListener(v -> filterSpinner.performClick());
        LinearLayout.LayoutParams fslp = new LinearLayout.LayoutParams(0, dp(44), 1f);
        fslp.rightMargin = dp(8);
        filterRow.addView(fsBox, fslp);

        favoriteButton = makeSecondaryButton("☆ 收藏", 12.5f);
        favoriteButton.setBackground(pillButtonBg(brandTonalColor, surfaceAltColor, brandTonalColor, 12f));
        favoriteButton.setTextColor(brandOnTonalColor);
        favoriteButton.setContentDescription("收藏或取消收藏当前节点");
        favoriteButton.setMinimumHeight(dp(44));
        favoriteButton.setPadding(dp(12), 0, dp(12), 0);
        favoriteButton.setOnClickListener(view -> toggleFavorite());
        filterRow.addView(favoriteButton, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, dp(44)));
        nodeCard.addView(filterRow);
        root.addView(nodeCard);

        // ---- 底部深色专业日志面板 ----
        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        logCard.setBackground(bordered(logBgColor, logBgColor, 18f));
        logCard.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout.LayoutParams lclp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        lclp.topMargin = dp(12);
        logCard.setLayoutParams(lclp);

        LinearLayout logHead = new LinearLayout(this);
        logHead.setOrientation(LinearLayout.HORIZONTAL);
        logHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView logTitle = new TextView(this);
        logTitle.setText("运行日志");
        logTitle.setTextSize(12);
        logTitle.setTypeface(null, Typeface.BOLD);
        logTitle.setTextColor(Color.parseColor("#93C5FD"));
        logHead.addView(logTitle);
        View ls = new View(this);
        logHead.addView(ls, new LinearLayout.LayoutParams(0, 1, 1f));
        TextView logLive = new TextView(this);
        logLive.setText("● LIVE");
        logLive.setTextSize(10);
        logLive.setTextColor(Color.parseColor("#64748B"));
        logHead.addView(logLive);
        logCard.addView(logHead);

        logView = new TextView(this);
        logView.setTextSize(11.5f);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextColor(logTextColor);
        logView.setLineSpacing(dp(2), 1.02f);
        logView.setTextIsSelectable(true);
        logView.setPadding(0, dp(6), 0, 0);
        ScrollView scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.addView(logView);
        logCard.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        root.addView(logCard);

        setContentView(root);

        if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) {
            pendingNode = ProxyVpnService.currentSelection;
        } else {
            pendingNode = ProxyVpnService.savedSelection(this);
        }
        rebuildSpinner();
        appendLog("欢迎使用 LuHui 手机代理：AI 出口按站固定到已验证节点（G✓=Gemini 验证通过，AI✓=ChatGPT 验证通过）。");
        appendLog("提示：公版不内置节点，可直接点「启动代理」自动抓源，或点「导入节点 / 订阅」。");

        refresh(ProxyVpnService.state,
                ProxyVpnService.state == ProxyVpnService.STATE_RUNNING
                        ? "已连接 · " + ProxyVpnService.runningNode : "未连接");

        // 公版不带任何内置节点；空池时给一次明确引导，别让用户点启动后只看到失败。
        if (allNodes.isEmpty()) {
            appendLog("节点池为空：直接点「启动代理」会自动从公开源找节点；也可以导入自己的订阅。");
            ui.post(this::showEmptyHint);
        }

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            // Ask once. Android shows the dialog again on every request, and a
            // user who said no should not be asked at each cold start; the app
            // works without the notification permission.
            boolean asked = getSharedPreferences("phoneproxy", MODE_PRIVATE)
                    .getBoolean("notif_asked", false);
            if (!asked) {
                getSharedPreferences("phoneproxy", MODE_PRIVATE).edit()
                        .putBoolean("notif_asked", true).apply();
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
            }
        }
    }

    // ------------------------------------------------------------- 节点列表

    private void rebuildSpinner() {
        changingFilter = true;
        populating = true;
        nodeLabels.clear();
        nodeTags.clear();
        nodeList.clear();
        allNodes.clear();
        favoriteKeys.clear();
        nodeLabels.add("自动 · 智能钉线（出口稳定，异常才换）");
        nodeTags.add("auto");
        try {
            favoriteKeys.addAll(ConfigBuilder.loadFavorites(this));
            allNodes.addAll(NodePool.sortedForDisplay(this, ConfigBuilder.loadNodes(this)));
            String query = searchInput == null ? "" : searchInput.getText().toString().trim().toLowerCase(Locale.ROOT);
            int filter = filterSpinner == null ? 0 : filterSpinner.getSelectedItemPosition();
            for (ConfigBuilder.Node n : allNodes) {
                String protocol = n.outbound.optString("protocol", "").toLowerCase(Locale.ROOT);
                boolean protocolMatch = filter == 0 || filter == 1
                        || (filter == 2 && protocol.equals("vless"))
                        || (filter == 3 && protocol.equals("vmess"))
                        || (filter == 4 && protocol.equals("trojan"))
                        || (filter == 5 && protocol.equals("shadowsocks"))
                        || (filter == 6 && protocol.equals("hysteria"));
                boolean favoriteMatch = filter != 1 || favoriteKeys.contains(n.key);
                boolean queryMatch = query.isEmpty() || (n.name + " " + n.tag + " " + protocol)
                        .toLowerCase(Locale.ROOT).contains(query);
                if (!protocolMatch || !favoriteMatch || !queryMatch) continue;
                nodeList.add(n);
                nodeTags.add(n.tag);
                nodeLabels.add(labelFor(n));
            }
            if (nodeList.isEmpty()) nodeLabels.add("没有匹配的节点");
        } catch (Exception e) {
            nodeLabels.add("节点读取失败");
            nodeTags.add("auto");
        }
        nodeAdapter = makeAdapter(nodeLabels);
        if (nodeCountBadge != null) {
            nodeCountBadge.setText(allNodes.size() + " 个节点");
        }
        spinner.setAdapter(nodeAdapter);
        int idx = nodeTags.indexOf(pendingNode);
        spinner.setSelection(idx < 0 ? 0 : idx);
        populating = false;
        changingFilter = false;
        updateFavoriteButton();
    }

    private void toggleFavorite() {
        int position = spinner.getSelectedItemPosition();
        if (position <= 0 || position >= nodeTags.size()) {
            toast("请先选择一个具体节点");
            return;
        }
        String tag = nodeTags.get(position);
        for (ConfigBuilder.Node node : allNodes) {
            if (!node.tag.equals(tag)) continue;
            boolean remove = favoriteKeys.contains(node.key);
            if (remove) favoriteKeys.remove(node.key);
            else favoriteKeys.add(node.key);
            if (!ConfigBuilder.saveFavorites(this, favoriteKeys)) {
                toast("安全存储不可用，收藏未保存");
                return;
            }
            toast(remove ? "已取消收藏" : "已收藏 " + node.name);
            rebuildSpinner();
            return;
        }
    }

    private void updateFavoriteButton() {
        if (favoriteButton == null) return;
        int position = spinner.getSelectedItemPosition();
        boolean selected = position > 0 && position < nodeTags.size();
        if (selected) {
            for (ConfigBuilder.Node node : allNodes) {
                if (node.tag.equals(nodeTags.get(position))) {
                    favoriteButton.setText(favoriteKeys.contains(node.key) ? "★ 已收藏" : "☆ 收藏");
                    return;
                }
            }
        }
        favoriteButton.setText("☆ 收藏");
    }

    private String labelFor(ConfigBuilder.Node n) {
        // 状态来自 NodeHealth（按节点指纹持久化，重启 App 也在），不再只看本次会话
        NodeHealth.Entry e = NodeHealth.get(this, n.key);
        long now = System.currentTimeMillis();
        String suffix;
        if (e == null || e.testedAt == 0) suffix = " · 未测";
        else if (e.ms > 0) suffix = " · " + e.ms + "ms"
                + (now - e.testedAt > NodeHealth.FRESH_MS ? "（较早）" : "");
        else suffix = " · 不可用";
        // v3.1：实测带宽（12 小时内）与「需要分片才通」标记
        if (e != null && e.ms > 0 && e.kbps > 0 && now - e.speedAt <= NodePool.SPEED_USE_MS) {
            suffix += e.kbps >= 1024
                    ? String.format(Locale.US, " · %.1fMB/s", e.kbps / 1024.0)
                    : " · " + e.kbps + "KB/s";
        }
        if (e != null && e.frag && e.ms > 0) suffix += " · 分片";
        // AI✓ = 这个节点实测过得了 ChatGPT/Claude 的地区闸门（AI 域名只走这些）
        return (favoriteKeys.contains(n.key) ? "★ " : "") + n.name
                + (n.gg ? " · G✓" : "") + (n.cg ? " · AI✓" : "") + suffix;
    }

    private void refreshLabels() {
        if (nodeAdapter == null) return;
        populating = true;
        for (int i = 0; i < nodeList.size() && i + 1 < nodeLabels.size(); i++) {
            nodeLabels.set(i + 1, labelFor(nodeList.get(i)));
        }
        nodeAdapter.notifyDataSetChanged();
        populating = false;
    }

    // ------------------------------------------------------------- 导入

    private void showImportDialog() {
        final String[] items = {
                "从公开源导入（抓取后在本机逐个实测，只留能连上的）",
                "粘贴分享链接 / 订阅地址",
                "订阅管理（更新 / 启停 / 删除）",
                "清理不可用的导入节点",
                "清空已导入的节点",
                "每应用代理（留空＝全部应用）"
        };
        new AlertDialog.Builder(this)
                .setTitle("导入节点")
                .setItems(items, (d, which) -> {
                    if (which == 0) importFromPublicSources();
                    else if (which == 1) showPasteDialog();
                    else if (which == 2) showSubscriptionManager();
                    else if (which == 3) pruneDead();
                    else if (which == 4) clearImported();
                    else showAppProxyDialog();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /**
     * 从内置的公开源列表抓节点。APK 里只有 URL、没有任何凭据：每次都是运行时现抓，
     * 所以公开版装完点这一下就能用，而仓库与安装包都不会泄露别人的节点。
     */
    private void importFromPublicSources() {
        appendLog("从公开源抓节点，并在本机网络逐个实测（1~4 分钟，只留能连上的；APK 不含任何凭据）…");
        importBtn.setEnabled(false);
        new Thread(() -> {
            List<String> logs = new ArrayList<>();
            try {
                final int added = NodePool.refreshFromPublic(this, logs, 240000L, 0,
                        (node, ms, done, all) -> {
                            if (done == all || done % 40 == 0) appendLog("  实测 " + done + "/" + all);
                        },
                        () -> runOnUiThread(() -> {
                            appendLog("后台实测收尾：又有新节点测通，已入池");
                            rebuildSpinner();
                        }));
                final int total = ConfigBuilder.loadImportedUris(this).size();
                runOnUiThread(() -> {
                    importBtn.setEnabled(true);
                    for (String l : logs) appendLog("  · " + l);
                    appendLog("公开源结果：新增 " + added + " 个实测可用节点，导入池共 " + total + " 个");
                    rebuildSpinner();
                    if (added > 0) {
                        toast("新增 " + added + " 个能连上的节点");
                        if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) {
                            appendLog("新节点已加入池子；当前 AI 钉选出口保持不动、不重启 VPN。");
                        }
                    } else {
                        toast("这次没找到能连上的新节点，稍后或换个网络再试");
                    }
                });
            } catch (Throwable e) {
                runOnUiThread(() -> {
                    importBtn.setEnabled(true);
                    for (String l : logs) appendLog("  · " + l);
                    toast("抓取失败：" + e.getMessage());
                    appendLog("抓取失败：" + e.getMessage());
                });
            }
        }, "public-sources").start();
    }

    private void pruneDead() {
        int n = NodePool.pruneDeadImports(this, 1);
        toast(n > 0 ? "清理了 " + n + " 个不可用节点" : "没有可清理的（未实测的节点不会被删）");
        appendLog("清理不可用导入节点：" + n + " 个");
        rebuildSpinner();
        if (n > 0 && ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) {
            applyStart(pendingNode, true);
        }
    }

    private void showPasteDialog() {
        EditText et = new EditText(this);
        et.setHint("粘贴 vless:// vmess:// ss:// trojan:// hysteria2:// 链接\n或 http(s) 订阅链接；支持多行");
        et.setMinLines(3);
        et.setGravity(Gravity.TOP | Gravity.START);
        String clip = clipboardText();
        if (clip != null && (clip.contains("://"))) et.setText(clip);

        new AlertDialog.Builder(this)
                .setTitle("粘贴导入")
                .setView(et)
                .setPositiveButton("导入", (d, w) -> doImport(et.getText().toString()))
                .setNegativeButton("取消", null)
                .show();
    }

    private String clipboardText() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null
                    && cm.getPrimaryClip().getItemCount() > 0) {
                CharSequence t = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
                return t == null ? null : t.toString();
            }
        } catch (Exception ignored) {}
        return null;
    }

    private void doImport(String text) {
        final String t = text == null ? "" : text.trim();
        if (t.isEmpty()) {
            toast("没有可导入的内容");
            return;
        }
        if (importControl != null) importControl.cancel();
        final TaskControl control = new TaskControl();
        importControl = control;
        new Thread(() -> {
            List<String> logs = new ArrayList<>();
            try {
                if (control.isCancelled()) return;
                List<String> uris;
                if (looksLikeSubscription(t)) {
                    String name = subscriptionName(t);
                    if (!ConfigBuilder.upsertSubscription(this, name, t)) {
                        throw new IllegalStateException("订阅地址安全存储失败");
                    }
                    appendLog("拉取订阅…");
                    uris = ConfigBuilder.fetchSubscription(t, control);
                } else {
                    uris = ConfigBuilder.splitUris(t);
                }
                if (control.isCancelled()) return;
                uris = ConfigBuilder.screenImports(this, uris, logs);
                if (control.isCancelled()) return;
                int added = NodePool.addUris(this, uris);
                if (looksLikeSubscription(t)) {
                    ConfigBuilder.saveSubscriptions(this, SubscriptionCatalog.touch(
                            ConfigBuilder.loadSubscriptions(this), t,
                            System.currentTimeMillis(), added));
                }
                int total = ConfigBuilder.loadImportedUris(this).size();
                runOnUiThread(() -> {
                    if (control.isCancelled() || isFinishing()) return;
                    for (String l : logs) appendLog("  · " + l);
                    toast("导入 " + added + " 个新节点（共 " + total + "），开始实测…");
                    appendLog("导入 " + added + " 个新节点（共 " + total + "）；自己的订阅不做筛除，只实测标注");
                    rebuildSpinner();
                    startServiceSafely(new Intent(this, ProxyVpnService.class)
                            .setAction(ProxyVpnService.ACTION_MEASURE));
                    if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) {
                        appendLog("导入的节点已入池并完成实测；当前连接不中断，无需重启代理");
                    }
                });
            } catch (Exception e) {
                if (control.isCancelled()) return;
                runOnUiThread(() -> {
                    if (control.isCancelled() || isFinishing()) return;
                    toast("导入失败：" + e.getMessage());
                    appendLog("导入失败：" + e.getMessage());
                });
            }
        }, "import").start();
    }

    /** http(s) 且带路径/查询串 → 视为订阅；否则按节点链接解析。 */
    private boolean looksLikeSubscription(String t) {
        if (!t.matches("(?is)^https?://.*")) return false;
        if (t.contains("\n") || t.contains("://") && t.indexOf("://") != t.lastIndexOf("://")) {
            return false;
        }
        String rest = t.substring(t.indexOf("://") + 3);
        int slash = rest.indexOf('/');
        int q = rest.indexOf('?');
        return (slash >= 0 && rest.substring(slash).length() > 1) || q >= 0;
    }

    private String subscriptionName(String url) throws GeneralSecurityException {
        List<SubscriptionCatalog.Record> records = ConfigBuilder.loadSubscriptions(this);
        for (SubscriptionCatalog.Record record : records) {
            if (record.url.equals(url)) return record.name;
        }
        String host;
        try { host = java.net.URI.create(url).getHost(); }
        catch (Exception ignored) { host = "subscription"; }
        String base = (host == null ? "subscription" : host)
                .replaceAll("[^A-Za-z0-9.-]", "_");
        if (base.isEmpty()) base = "subscription";
        String candidate = base.substring(0, Math.min(36, base.length()));
        int suffix = 2;
        while (true) {
            String name = candidate + (suffix == 2 ? "" : " " + suffix);
            boolean used = false;
            for (SubscriptionCatalog.Record record : records) {
                if (record.name.equals(name)) { used = true; break; }
            }
            if (!used) return name;
            suffix++;
        }
    }

    private void showSubscriptionManager() {
        List<SubscriptionCatalog.Record> records;
        try {
            records = ConfigBuilder.loadSubscriptions(this);
        } catch (Exception error) {
            toast("订阅读取失败：安全存储不可用，未修改任何数据");
            return;
        }
        String[] labels = new String[records.size()];
        for (int i = 0; i < records.size(); i++) {
            SubscriptionCatalog.Record record = records.get(i);
            labels[i] = record.name + (record.enabled ? " · 已启用" : " · 已停用")
                    + (record.lastUpdate > 0 ? " · 上次新增 " + record.lastCount : " · 尚未更新");
        }
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle("订阅管理")
                .setNegativeButton("关闭", null)
                .setNeutralButton("添加订阅", (dialog, which) -> showPasteDialog());
        if (labels.length > 0) {
            builder.setItems(labels, (dialog, which) -> {
                SubscriptionCatalog.Record record = records.get(which);
                new AlertDialog.Builder(this)
                        .setTitle(record.name)
                        .setItems(new String[]{"立即更新", record.enabled ? "停用" : "启用",
                                "删除订阅（保留已导入节点）"}, (actionDialog, action) -> {
                            if (action == 0) {
                                updateSubscription(record);
                            } else if (action == 1) {
                                boolean saved = ConfigBuilder.saveSubscriptions(this,
                                        SubscriptionCatalog.setEnabled(records, record.url, !record.enabled));
                                toast(saved ? (record.enabled ? "订阅已停用" : "订阅已启用") : "安全存储不可用");
                            } else {
                                boolean saved = ConfigBuilder.saveSubscriptions(this,
                                        SubscriptionCatalog.remove(records, record.url));
                                toast(saved ? "订阅已删除，已导入节点仍保留" : "安全存储不可用");
                            }
                        })
                        .setNegativeButton("取消", null)
                        .show();
            });
        } else {
            builder.setMessage("还没有保存的订阅。添加后地址会加密保存，更新时只显示名称和数量。");
        }
        builder.show();
    }

    private void updateSubscription(SubscriptionCatalog.Record record) {
        if (importControl != null) importControl.cancel();
        final TaskControl control = new TaskControl();
        importControl = control;
        importBtn.setEnabled(false);
        new Thread(() -> {
            List<String> logs = new ArrayList<>();
            try {
                List<String> uris = ConfigBuilder.fetchSubscription(record.url, control);
                if (control.isCancelled()) return;
                uris = ConfigBuilder.screenImports(this, uris, logs);
                if (control.isCancelled()) return;
                int added = NodePool.addUris(this, uris);
                if (!ConfigBuilder.saveSubscriptions(this, SubscriptionCatalog.touch(
                        ConfigBuilder.loadSubscriptions(this), record.url,
                        System.currentTimeMillis(), added))) {
                    throw new IllegalStateException("订阅元数据安全存储失败");
                }
                runOnUiThread(() -> {
                    importBtn.setEnabled(true);
                    if (control.isCancelled() || isFinishing()) return;
                    for (String line : logs) appendLog("  · " + line);
                    toast("订阅更新完成，新增 " + added + " 个节点");
                    appendLog("订阅 " + record.name + " 更新完成：新增 " + added + " 个节点");
                    rebuildSpinner();
                });
            } catch (Exception error) {
                runOnUiThread(() -> {
                    importBtn.setEnabled(true);
                    if (control.isCancelled() || isFinishing()) return;
                    toast("订阅更新失败：" + error.getMessage());
                    appendLog("订阅 " + record.name + " 更新失败");
                });
            }
        }, "subscription-update").start();
    }

    private void showAppProxyDialog() {
        try {
            List<android.content.pm.ApplicationInfo> apps = getPackageManager().getInstalledApplications(0);
            List<String> packages = new ArrayList<>();
            List<String> labels = new ArrayList<>();
            for (android.content.pm.ApplicationInfo info : apps) {
                if (info.packageName.equals(getPackageName())) continue;
                packages.add(info.packageName);
                labels.add(getPackageManager().getApplicationLabel(info) + "\n" + info.packageName);
            }
            HashSet<String> selected = new HashSet<>();
            try {
                String raw = SecureStore.get(this, "allowed_apps");
                if (raw != null) {
                    JSONArray array = new JSONArray(raw);
                    for (int i = 0; i < array.length(); i++) selected.add(array.optString(i));
                }
            } catch (Exception ignored) {}
            boolean[] checked = new boolean[packages.size()];
            for (int i = 0; i < packages.size(); i++) checked[i] = selected.contains(packages.get(i));
            new AlertDialog.Builder(this)
                    .setTitle("每应用代理")
                    .setMultiChoiceItems(labels.toArray(new String[0]), checked, (dialog, which, isChecked) -> {
                        if (isChecked) selected.add(packages.get(which));
                        else selected.remove(packages.get(which));
                    })
                    .setPositiveButton("保存并重连", (dialog, which) -> {
                        JSONArray array = new JSONArray();
                        for (String value : selected) array.put(value);
                        if (!SecureStore.put(this, "allowed_apps", array.toString())) {
                            toast("安全存储不可用，未保存");
                            return;
                        }
                        toast(selected.isEmpty() ? "已恢复全部应用代理" : "已保存 " + selected.size() + " 个应用");
                        if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) applyStart(pendingNode, true);
                    })
                    .setNegativeButton("取消", null)
                    .show();
        } catch (Exception error) {
            toast("无法读取应用列表：" + error.getMessage());
        }
    }

    private void clearImported() {
        ConfigBuilder.saveImportedUris(this, new ArrayList<>());
        ConfigBuilder.clearKernelBad(this);
        toast("已清空导入节点");
        appendLog("已清空导入节点");
        rebuildSpinner();
        if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) {
            applyStart(pendingNode, true);
        }
    }

    // ------------------------------------------------------------- 启停

    private void onButton() {
        if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) {
            Intent i = new Intent(this, ProxyVpnService.class)
                    .setAction(ProxyVpnService.ACTION_STOP);
            // 停止不需要前台服务，用 startService 就够；但服务可能已被系统回收，
            // 这时 startService 会抛 IllegalStateException，兜住即可。
            try {
                startService(i);
            } catch (Exception e) {
                appendLog("无法通知服务停止：" + briefError(e));
                ProxyVpnService.state = ProxyVpnService.STATE_IDLE;
                refresh(ProxyVpnService.STATE_IDLE, "未连接");
            }
            return;
        }
        startWithVpnConsent();
    }

    /** 统一启动入口：必须先走 VpnService.prepare 授权流程，否则全新安装 establish() 必返回 null。 */
    private void startWithVpnConsent() {
        if (ProxyVpnService.state == ProxyVpnService.STATE_CONNECTING) return;
        if (allNodes.isEmpty()) {
            appendLog("节点池为空：启动时会自动从公开源抓取并实测，约 1~3 分钟…");
        }
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            try {
                startActivityForResult(consent, REQ_VPN);
            } catch (Exception e) {
                appendLog("无法请求 VPN 授权：" + briefError(e));
            }
            return;
        }
        applyStart(pendingNode);
    }

    private String appVersionName() {
        try {
            String vn = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
            if (vn != null && !vn.isEmpty()) return vn;
        } catch (Throwable ignored) {}
        return "4.2.0";
    }

    private void showEmptyHint() {
        if (emptyHinted || isFinishing()) return;
        emptyHinted = true;
        new AlertDialog.Builder(this)
                .setTitle("还没有节点")
                .setMessage("公版不预置任何他人节点凭据，保护你的账号安全。\n\n"
                        + "点「立即启动」：App 会自动从公开源抓节点、在当前网络逐个实测，"
                        + "并先验证 Gemini / ChatGPT / Claude 可用地区出口后再固定连接（首次约 1~3 分钟）。\n\n"
                        + "已有订阅链接或分享链接？也可以点「去导入」。")
                .setPositiveButton("立即启动", (d, w) -> {
                    if (ProxyVpnService.state != ProxyVpnService.STATE_RUNNING) {
                        startWithVpnConsent();
                    }
                })
                .setNeutralButton("去导入", (d, w) -> showImportDialog())
                .setNegativeButton("稍后", null)
                .show();
    }

    private void showKillSwitchGuide() {
        if (isFinishing() || getSharedPreferences("phoneproxy", MODE_PRIVATE)
                .getBoolean("kill_switch_guided", false)) return;
        getSharedPreferences("phoneproxy", MODE_PRIVATE).edit()
                .putBoolean("kill_switch_guided", true).apply();
        new AlertDialog.Builder(this)
                .setTitle("开启 VPN 防泄漏")
                .setMessage("当前 TUN 已接管 IPv4/IPv6。若要在隧道意外断开时也阻止裸连，"
                        + "请到系统 VPN 设置为本应用开启「始终开启 VPN」和「阻止无 VPN 的连接」。"
                        + "不同 Android 版本的名称可能不同。")
                .setPositiveButton("打开 VPN 设置", (d, w) -> {
                    try { startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS)); }
                    catch (Exception ignored) { appendLog("无法打开系统 VPN 设置，请手动前往设置"); }
                })
                .setNegativeButton("稍后", null)
                .show();
    }

    private void applyStart(String node) {
        applyStart(node, false);
    }

    private void applyStart(String node, boolean force) {
        appliedSelection = node == null ? "auto" : node;
        Intent i = new Intent(this, ProxyVpnService.class)
                .setAction(ProxyVpnService.ACTION_START)
                .putExtra(ProxyVpnService.EXTRA_NODE, appliedSelection)
                .putExtra(ProxyVpnService.EXTRA_FORCE, force);
        try {
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
            else startService(i);
        } catch (Exception e) {
            // Android 12+ 在应用处于后台时禁止启动前台服务
            // （ForegroundServiceStartNotAllowedException），以前会直接把进程崩掉。
            appendLog("无法启动代理服务：" + briefError(e));
            refresh(ProxyVpnService.STATE_IDLE, "启动失败：" + briefError(e));
        }
    }

    /**
     * 统一的「拉起后台服务」入口：API 26+ 用 startForegroundService，
     * 并把启动限制（Android 12+ 后台启动前台服务）等异常就地收口成一条日志。
     * 按钮点了没反应也比整个 App 闪退好。
     */
    private void startServiceSafely(Intent i) {
        try {
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
            else startService(i);
        } catch (Exception e) {
            appendLog("无法启动后台服务：" + briefError(e));
        }
    }

    /** 异常摘要：类名 + 截断后的 message，避免日志里出现过长或空的内容。 */
    private static String briefError(Throwable e) {
        if (e == null) return "未知错误";
        String name = e.getClass().getSimpleName();
        if (name == null || name.isEmpty()) name = "异常";
        String msg = e.getMessage();
        if (msg == null || msg.trim().isEmpty()) return name;
        msg = msg.trim();
        if (msg.length() > 120) msg = msg.substring(0, 120) + "…";
        return name + ": " + msg;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            // 授权界面回来时 Activity 可能已经被回收/正在销毁：
            // 这时再 refresh() 或弹 dialog 会操作已销毁的窗口而崩溃。
            if (isFinishing()) return;
            if (resultCode == RESULT_OK) applyStart(pendingNode);
            else appendLog("VPN 授权被拒绝，无法启动");
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        ProxyVpnService.listener = this;
        String d;
        if (ProxyVpnService.state == ProxyVpnService.STATE_RUNNING) {
            d = "已连接 · " + ProxyVpnService.runningNode;
        } else if (ProxyVpnService.state == ProxyVpnService.STATE_CONNECTING) {
            d = "正在连接…";
        } else {
            d = "未连接";
        }
        refresh(ProxyVpnService.state, d);
        rebuildSpinner();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (ProxyVpnService.listener == this) ProxyVpnService.listener = null;
    }

    @Override
    protected void onDestroy() {
        if (importControl != null) importControl.cancel();
        ui.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    // ------------------------------------------------------- Listener 回调

    @Override
    public void onStateChanged(int state, String detail) {
        ui.post(() -> {
            refresh(state, detail);
            if (state == ProxyVpnService.STATE_RUNNING) {
                appliedSelection = ProxyVpnService.currentSelection;
                showKillSwitchGuide();
            }
        });
    }

    @Override
    public void onLog(String line) {
        ui.post(() -> appendLog(line));
    }

    @Override
    public void onTraffic(long upBps, long downBps, String activeTag) {
        ui.post(() -> {
            if (ProxyVpnService.state != ProxyVpnService.STATE_RUNNING) {
                traffic.setText("");
                return;
            }
            StringBuilder sb = new StringBuilder();
            sb.append("↓ ").append(fmtSpeed(downBps))
              .append("   ↑ ").append(fmtSpeed(upBps));
            if (activeTag != null && !activeTag.isEmpty()) {
                String shown = activeTag;
                for (ConfigBuilder.Node n : allNodes) {
                    if (activeTag.equals(n.tag)) { shown = n.name; break; }
                }
                if ("balancer".equals(shown)) shown = "自动优选";
                sb.append("   走 ").append(shown);
            }
            traffic.setText(sb.toString());
        });
    }

    @Override
    public void onMeasure(String tag, long ms) {
        // 实测几百个节点时回调很密，合并成每 400ms 刷一次标签
        if (labelRefreshPending) return;
        labelRefreshPending = true;
        ui.postDelayed(() -> {
            labelRefreshPending = false;
            refreshLabels();
        }, 400);
    }

    @Override
    public void onNodesChanged() {
        ui.post(this::rebuildSpinner);
    }

    @Override
    public void onGate(String tag, boolean ok, int done, int total) {
        ui.post(() -> {
            gateTotal = total;
            if (ok) gateOk++;
            if (done >= total) {
                gateBtn.setText("AI 闸门");
                appendLog("AI 地区闸门结果：本轮 " + gateOk + "/" + total
                        + " 个候选至少通过一个 AI 站"
                        + (gateOk == 0 ? "（本轮未测通，已保留原有合格节点资格）" : "；当前可用的钉选出口保持不变"));
                gateOk = 0;
                gateTotal = 0;
                rebuildSpinner();   // 重新读一遍 cg 标记，标签上的 AI✓ 才会更新
            } else if (!ok) {
                appendLog("  " + tag + " 未通过 AI 闸门（" + done + "/" + total + "）");
                gateBtn.setText("验证中 " + done + "/" + total);
            } else {
                gateBtn.setText("验证中 " + done + "/" + total);
            }
        });
    }

    // ------------------------------------------------------------- 视图

    private void refresh(int state, String detail) {
        status.setText(detail);
        if (statusPill == null) return;
        switch (state) {
            case ProxyVpnService.STATE_RUNNING:
                button.setText("断开代理");
                button.setEnabled(true);
                button.setBackground(pillButtonBg(dangerBgColor, surfaceAltColor, dangerBgColor, 14f));
                button.setTextColor(dangerColor);
                spinner.setEnabled(true); // 运行中可直接换节点
                status.setTextColor(textPrimaryColor);
                statusPill.setText("● 运行中");
                statusPill.setTextColor(successColor);
                statusPill.setBackground(box(successBgColor, 20f));
                break;
            case ProxyVpnService.STATE_CONNECTING:
                button.setText("正在连接…");
                button.setEnabled(false);
                button.setBackground(pillButtonBg(surfaceAltColor, surfaceAltColor, surfaceAltColor, 14f));
                button.setTextColor(textMutedColor);
                spinner.setEnabled(false);
                status.setTextColor(textPrimaryColor);
                statusPill.setText("● 连接中");
                statusPill.setTextColor(warnColor);
                statusPill.setBackground(box(warnBgColor, 20f));
                break;
            default:
                button.setText("启动代理");
                button.setEnabled(true);
                button.setBackground(pillButtonBg(brandColor, brandPressedColor, surfaceAltColor, 14f));
                button.setTextColor(Color.WHITE);
                spinner.setEnabled(true);
                if ("未连接".equals(detail)) status.setText("点击启动即可智能选线");
                status.setTextColor(textPrimaryColor);
                statusPill.setText("● 未连接");
                statusPill.setTextColor(textSecondaryColor);
                statusPill.setBackground(box(surfaceAltColor, 20f));
                traffic.setText("");
        }
    }

    private void initPalette(boolean dark) {
        secondaryColor = dark ? Color.parseColor("#CBD5E1") : Color.parseColor("#475569");
        if (dark) {
            bgColorValue = Color.parseColor("#0B1220");
            surfaceColor = Color.parseColor("#151E2E");
            surfaceAltColor = Color.parseColor("#1D2A3E");
            strokeColor = Color.parseColor("#28364E");
            textPrimaryColor = Color.parseColor("#F1F5F9");
            textSecondaryColor = Color.parseColor("#CBD5E1");
            textMutedColor = Color.parseColor("#94A3B8");
            brandColor = Color.parseColor("#3B82F6");
            brandPressedColor = Color.parseColor("#2563EB");
            brandTonalColor = Color.parseColor("#1B3358");
            brandOnTonalColor = Color.parseColor("#93C5FD");
            successColor = Color.parseColor("#4ADE80");
            successBgColor = Color.parseColor("#14372A");
            warnColor = Color.parseColor("#FBBF24");
            warnBgColor = Color.parseColor("#3E2E10");
            dangerColor = Color.parseColor("#F87171");
            dangerBgColor = Color.parseColor("#3F1B23");
            logBgColor = Color.parseColor("#070D19");
            logTextColor = Color.parseColor("#CBD5E1");
        } else {
            bgColorValue = Color.parseColor("#F3F6FB");
            surfaceColor = Color.parseColor("#FFFFFF");
            surfaceAltColor = Color.parseColor("#F1F5F9");
            strokeColor = Color.parseColor("#E2E8F0");
            textPrimaryColor = Color.parseColor("#0F172A");
            textSecondaryColor = Color.parseColor("#475569");
            textMutedColor = Color.parseColor("#64748B");
            brandColor = Color.parseColor("#2B5CE6");
            brandPressedColor = Color.parseColor("#1D47C4");
            brandTonalColor = Color.parseColor("#E6EEFF");
            brandOnTonalColor = Color.parseColor("#1D47C4");
            successColor = Color.parseColor("#15803D");
            successBgColor = Color.parseColor("#DCFCE7");
            warnColor = Color.parseColor("#B45309");
            warnBgColor = Color.parseColor("#FEF3C7");
            dangerColor = Color.parseColor("#DC2626");
            dangerBgColor = Color.parseColor("#FEE2E2");
            logBgColor = Color.parseColor("#0F172A");
            logTextColor = Color.parseColor("#CBD5E1");
        }
    }

    private void applyWindowChrome(boolean dark) {
        try {
            getWindow().setBackgroundDrawable(new ColorDrawable(bgColorValue));
            if (Build.VERSION.SDK_INT < 35) {
                getWindow().setStatusBarColor(bgColorValue);
                getWindow().setNavigationBarColor(bgColorValue);
            }
            int flags = getWindow().getDecorView().getSystemUiVisibility();
            if (dark) {
                flags &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                if (Build.VERSION.SDK_INT >= 26) flags &= ~View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            } else {
                flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                if (Build.VERSION.SDK_INT >= 26) flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            }
            getWindow().getDecorView().setSystemUiVisibility(flags);
        } catch (Throwable ignored) {
        }
    }

    private GradientDrawable box(int color, float radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.RECTANGLE);
        g.setColor(color);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    private GradientDrawable strokeBorderDrawable(int fill, int stroke, float radiusDp) {
        GradientDrawable g = box(fill, radiusDp);
        g.setStroke(dp(1), stroke);
        return g;
    }

    private GradientDrawable bordered(int fill, int stroke, float radiusDp) {
        return strokeBorderDrawable(fill, stroke, radiusDp);
    }

    private StateListDrawable pillButtonBg(int normal, int pressed, int disabled, float radiusDp) {
        StateListDrawable s = new StateListDrawable();
        s.addState(new int[]{android.R.attr.state_pressed}, box(pressed, radiusDp));
        s.addState(new int[]{-android.R.attr.state_enabled}, box(disabled, radiusDp));
        s.addState(new int[]{}, box(normal, radiusDp));
        return s;
    }

    private LinearLayout card(float radiusDp, int padH, int padV) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(bordered(surfaceColor, strokeColor, radiusDp));
        card.setPadding(dp(padH), dp(padV), dp(padH), dp(padV));
        return card;
    }

    private Button makeSecondaryButton(String text, float textSp) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextSize(textSp);
        b.setAllCaps(false);
        b.setTypeface(null, Typeface.BOLD);
        b.setTextColor(textPrimaryColor);
        b.setGravity(Gravity.CENTER);
        b.setElevation(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setPadding(dp(6), 0, dp(6), 0);
        b.setBackground(borderedBtnBg(surfaceColor, surfaceAltColor, strokeColor, 14f));
        return b;
    }

    private StateListDrawable borderedBtnBg(int normal, int pressed, int stroke, float radiusDp) {
        StateListDrawable s = new StateListDrawable();
        s.addState(new int[]{android.R.attr.state_pressed}, bordered(surfaceAltColor, stroke, radiusDp));
        s.addState(new int[]{-android.R.attr.state_enabled}, bordered(normal, stroke, radiusDp));
        s.addState(new int[]{}, bordered(normal, stroke, radiusDp));
        return s;
    }

    private ArrayAdapter<String> makeAdapter(final List<String> items) {
        return new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
            @Override public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                styleSpinnerRow(tv, false);
                return tv;
            }
            @Override public View getDropDownView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getDropDownView(position, convertView, parent);
                styleSpinnerRow(tv, true);
                return tv;
            }
        };
    }

    private ArrayAdapter<String> makeAdapter(String[] items) {
        List<String> list = new ArrayList<>();
        for (String s : items) list.add(s);
        return makeAdapter(list);
    }

    private TextView makeChevron() {
        TextView c = new TextView(this);
        c.setText("▾");
        c.setTextSize(15);
        c.setGravity(Gravity.CENTER);
        c.setTextColor(textMutedColor);
        return c;
    }

    private void styleSpinnerRow(TextView tv, boolean dropdown) {
        tv.setTextColor(textPrimaryColor);
        tv.setTextSize(13.5f);
        tv.setGravity(Gravity.CENTER_VERTICAL);
        tv.setMaxLines(dropdown ? 2 : 1);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        tv.setPadding(dp(12), dropdown ? dp(12) : dp(4), dropdown ? dp(12) : dp(2), dropdown ? dp(12) : dp(4));
        if (dropdown) {
            tv.setMinHeight(dp(48));
            tv.setBackgroundColor(Color.TRANSPARENT);
        }
    }

    private void appendLog(String line) {
        // The import and probe paths log from background threads; touching a
        // TextView there throws CalledFromWrongThreadException and swallows the
        // real error (found on the emulator, v2.5 build).
        if (Looper.myLooper() != Looper.getMainLooper()) {
            runOnUiThread(() -> appendLog(line));
            return;
        }
        logBuf.append(line).append('\n');
        if (logBuf.length() > 8000) logBuf.delete(0, logBuf.length() - 8000);
        logView.setText(logBuf.toString());
    }

    private void toast(String s) {
        // Same reason: a toast from a background thread is a no-op on newer
        // Android versions and hides the message the user needs.
        if (Looper.myLooper() != Looper.getMainLooper()) {
            runOnUiThread(() -> toast(s));
            return;
        }
        android.widget.Toast.makeText(this, s, android.widget.Toast.LENGTH_SHORT).show();
    }

    private String fmtSpeed(long bps) {
        if (bps < 1024) return bps + " B/s";
        if (bps < 1024 * 1024) return String.format(Locale.US, "%.0f KB/s", bps / 1024.0);
        return String.format(Locale.US, "%.1f MB/s", bps / 1048576.0);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private int dp(float v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
