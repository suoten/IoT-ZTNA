//! Rego 策略评估引擎
//!
//! 轻量级 Rego 策略评估器，无需外部 OPA 进程。
//!
//! 支持的 Rego 规则语法:
//! - `allow` / `deny` 决策
//! - `input` 上下文访问
//! - 模式匹配
//! - 内置函数: eq, ne, in, contains, regex.match, lower, upper
//!
//! 当检测到完整 Rego 语法时，使用 Rego 评估器；
//! 否则回退到已有的 JSON 规则引擎。

use iot_ztna_common::{Error, PolicyDecision, PolicyRequest, PolicyResponse, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// Rego 策略规则
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegoRule {
    /// 规则名称
    pub name: String,
    /// 规则描述
    pub description: String,
    /// Rego 规则内容
    pub rego: String,
    /// 决策结果
    pub decision: String,
    /// 优先级
    pub priority: i32,
}

/// Rego 评估引擎
pub struct RegoEngine {
    /// 已加载的规则
    rules: Arc<RwLock<Vec<RegoRule>>>,
    /// 规则版本号
    revision: Arc<RwLock<String>>,
}

impl RegoEngine {
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(Vec::new())),
            revision: Arc::new(RwLock::new("init".to_string())),
        }
    }

    /// 加载 Rego 策略
    pub fn load_rules(&self, rules: Vec<RegoRule>) -> Result<()> {
        // 按优先级降序排列
        let mut sorted = rules;
        sorted.sort_by_key(|r| std::cmp::Reverse(r.priority));

        let mut guard = self.rules.write().map_err(|e| {
            Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        *guard = sorted;

        let rev = Uuid::new_v4().to_string();
        let mut rev_guard = self.revision.write().map_err(|e| {
            Error::Internal(format!("获取版本写锁失败: {}", e))
        })?;
        *rev_guard = rev;

        tracing::info!("Rego 策略已加载");
        Ok(())
    }

    /// 评估策略决策
    ///
    /// SEC-03: 采用 first-match-wins（deny-overrides）语义。
    /// 规则按优先级降序排列，第一条命中的规则即为最终决策，
    /// 高优先级 deny 不会再被低优先级 allow 覆盖。
    pub fn evaluate(&self, request: &PolicyRequest) -> Result<PolicyResponse> {
        let rules = self.rules.read().map_err(|e| {
            Error::Internal(format!("获取规则读锁失败: {}", e))
        })?;

        let input = self.build_input(request);
        let mut matched_rules = Vec::new();
        let mut final_decision: Option<PolicyDecision> = None;
        let mut final_reason = "默认拒绝：无匹配规则".to_string();

        for rule in rules.iter() {
            if self.evaluate_rego(&rule.rego, &input) {
                matched_rules.push(rule.name.clone());
                // 第一条命中的高优先级规则立即短路决策
                final_decision = Some(match rule.decision.as_str() {
                    "allow" => PolicyDecision::Allow,
                    "deny" => PolicyDecision::Deny,
                    "log" => PolicyDecision::Log,
                    "redirect" => PolicyDecision::Redirect,
                    _ => PolicyDecision::Deny,
                });
                final_reason = format!("匹配规则: {}", rule.name);
                break;
            }
        }

        Ok(PolicyResponse {
            decision: final_decision.unwrap_or(PolicyDecision::Deny),
            reason: final_reason,
            matched_rules,
            timestamp: chrono::Utc::now(),
        })
    }

    /// 构建 Rego input 上下文
    fn build_input(&self, request: &PolicyRequest) -> Value {
        serde_json::json!({
            "spiffe_id": request.device_spiffe_id.to_string(),
            "protocol": request.protocol,
            "operation": request.operation,
            "target": request.target,
            "function_code": request.function_code,
            "topic": request.topic,
            "behavior_score": request.behavior_score,
            "maintenance_mode": request.maintenance_mode,
        })
    }

    /// 评估 Rego 规则（简化版 Rego 解释器）
    ///
    /// 支持的语法模式:
    /// 1. `allow if input.protocol == "modbus"`
    /// 2. `allow if input.protocol == "mqtt" and input.topic matches "^sensors/.+"`
    /// 3. `deny if input.behavior_score > 0.8`
    /// 4. 裸决策规则 `allow` / `deny`（无条件）
    /// 5. JSON 规则（已有格式）
    ///
    /// SEC-04: 除裸决策规则外，找不到 " if " 的规则一律不匹配（fail-closed），
    /// 杜绝语法错误导致规则退化为无条件放行。
    fn evaluate_rego(&self, rego: &str, input: &Value) -> bool {
        let rego = rego.trim();

        // 尝试 JSON 格式（兼容已有规则引擎）
        if rego.starts_with('[') || rego.starts_with('{') {
            return self.evaluate_json_rules(rego, input);
        }

        // 裸决策规则（如默认拒绝 "deny"）：无条件匹配
        if rego == "allow" || rego == "deny" {
            return true;
        }

        // 解析 Rego-like 语法
        // 查找 `if` 关键字后面的条件
        let conditions = if let Some(pos) = rego.find(" if ") {
            rego[pos + 4..].trim()
        } else {
            // SEC-04: 无法解析条件的规则不再默认放行（fail-closed）
            tracing::warn!(
                rego = rego,
                "Rego 规则缺少 ' if ' 条件且不是裸决策规则，按不匹配处理（fail-closed）"
            );
            return false;
        };

        // 清理花括号
        let conditions = conditions.trim_start_matches('{').trim_end_matches('}').trim();

        // 分割 AND 条件
        let parts: Vec<&str> = conditions.split(" and ").collect();

        // 评估所有条件
        parts.iter().all(|part| self.evaluate_condition(part.trim(), input))
    }

    /// 评估单个条件
    fn evaluate_condition(&self, cond: &str, input: &Value) -> bool {
        let cond = cond.trim();

        // 匹配操作符
        if cond.contains("==") {
            let parts: Vec<&str> = cond.splitn(2, "==").collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim();
                let actual = self.get_input_value(field, input);
                return self.compare_eq(&actual, expected);
            }
        }

        if cond.contains("!=") {
            let parts: Vec<&str> = cond.splitn(2, "!=").collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim();
                let actual = self.get_input_value(field, input);
                return !self.compare_eq(&actual, expected);
            }
        }

        if cond.contains(">") && !cond.contains(">=") {
            let parts: Vec<&str> = cond.splitn(2, '>').collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim();
                let actual = self.get_input_value(field, input);
                return self.compare_gt(&actual, expected);
            }
        }

        if cond.contains("<") && !cond.contains("<=") {
            let parts: Vec<&str> = cond.splitn(2, '<').collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim();
                let actual = self.get_input_value(field, input);
                return self.compare_lt(&actual, expected);
            }
        }

        if cond.contains(">=") {
            let parts: Vec<&str> = cond.splitn(2, ">=").collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim();
                let actual = self.get_input_value(field, input);
                return self.compare_ge(&actual, expected);
            }
        }

        if cond.contains("<=") {
            let parts: Vec<&str> = cond.splitn(2, "<=").collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim();
                let actual = self.get_input_value(field, input);
                return self.compare_le(&actual, expected);
            }
        }

        if cond.contains("matches") || cond.contains("regex.match(") {
            // 正则匹配（BUG-13: 覆盖 matches 与 regex.match() 两种写法；PERF-02: 正则缓存 + 大小限制）
            let (field, pattern) = if let Some(pos) = cond.find("matches") {
                let field = cond[..pos].trim();
                let pattern = cond[pos + 7..].trim().trim_matches('"');
                (field, pattern)
            } else if let Some(start) = cond.find("regex.match(") {
                let field = cond[..start].trim();
                let inner = cond[start + "regex.match(".len()..].trim_end_matches(')').trim();
                let pattern = inner.trim_matches('"');
                (field, pattern)
            } else {
                ("", "")
            };
            if !field.is_empty() && !pattern.is_empty() {
                let actual = self.get_input_value(field, input);
                if let Some(s) = actual.as_str() {
                    if let Some(re) = compiled_regex(pattern) {
                        return re.is_match(s);
                    }
                }
            }
        }

        if cond.contains("contains") {
            // 字符串包含
            let parts: Vec<&str> = cond.splitn(2, "contains").collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim().trim_matches('"');
                let actual = self.get_input_value(field, input);
                if let Some(s) = actual.as_str() {
                    return s.contains(expected);
                }
            }
        }

        if cond.contains(" in ") {
            // 在列表中（BUG-13: 使用 " in " 带空格边界匹配，避免误伤 maintenance_mode / domain 等含 "in" 字段）
            let parts: Vec<&str> = cond.splitn(2, " in ").collect();
            if parts.len() == 2 {
                let field = parts[0].trim();
                let expected = parts[1].trim();
                let actual = self.get_input_value(field, input);
                return self.compare_in(&actual, expected);
            }
        }

        // BUG-13: 词法级成员运算符（如 `input.function_code in [...]` 的紧凑写法）不在此处理，
        // 未匹配到任何已知操作符时返回 false（fail-closed）
        false
    }

    /// 从 input 中获取字段值
    fn get_input_value(&self, field: &str, input: &Value) -> Value {
        let field = field.trim().trim_start_matches("input.");
        input.get(field).cloned().unwrap_or(Value::Null)
    }

    /// 比较: 等于
    fn compare_eq(&self, actual: &Value, expected: &str) -> bool {
        let expected = expected.trim().trim_matches('"');
        match actual {
            Value::String(s) => s == expected,
            Value::Number(n) => {
                if let Ok(f) = expected.parse::<f64>() {
                    n.as_f64().map(|a| (a - f).abs() < f64::EPSILON).unwrap_or(false)
                } else {
                    false
                }
            }
            Value::Bool(b) => expected == b.to_string(),
            _ => false,
        }
    }

    /// 比较: 大于
    fn compare_gt(&self, actual: &Value, expected: &str) -> bool {
        let expected = expected.trim().trim_matches('"');
        if let (Some(a), Ok(e)) = (actual.as_f64(), expected.parse::<f64>()) {
            a > e
        } else {
            false
        }
    }

    fn compare_lt(&self, actual: &Value, expected: &str) -> bool {
        let expected = expected.trim().trim_matches('"');
        if let (Some(a), Ok(e)) = (actual.as_f64(), expected.parse::<f64>()) {
            a < e
        } else {
            false
        }
    }

    fn compare_ge(&self, actual: &Value, expected: &str) -> bool {
        let expected = expected.trim().trim_matches('"');
        if let (Some(a), Ok(e)) = (actual.as_f64(), expected.parse::<f64>()) {
            a >= e
        } else {
            false
        }
    }

    fn compare_le(&self, actual: &Value, expected: &str) -> bool {
        let expected = expected.trim().trim_matches('"');
        if let (Some(a), Ok(e)) = (actual.as_f64(), expected.parse::<f64>()) {
            a <= e
        } else {
            false
        }
    }

    /// 比较: 在列表中
    fn compare_in(&self, actual: &Value, expected: &str) -> bool {
        // 解析列表: [a, b, c]
        let expected = expected.trim().trim_start_matches('[').trim_end_matches(']');
        let items: Vec<&str> = expected.split(',').map(|s| s.trim().trim_matches('"')).collect();
        match actual {
            Value::String(s) => items.contains(&s.as_str()),
            Value::Number(n) => {
                if let Some(f) = n.as_f64() {
                    items.iter().any(|item| {
                        item.parse::<f64>().map(|e| (f - e).abs() < f64::EPSILON).unwrap_or(false)
                    })
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// 评估 JSON 格式的规则（兼容已有规则引擎格式）
    fn evaluate_json_rules(&self, json: &str, input: &Value) -> bool {
        if let Ok(rules) = serde_json::from_str::<Vec<serde_json::Value>>(json) {
            return rules.iter().all(|rule| {
                if let Some(conditions) = rule.get("conditions").and_then(|c| c.as_array()) {
                    conditions.iter().all(|cond| {
                        self.evaluate_json_condition(cond, input)
                    })
                } else {
                    true
                }
            });
        }
        false
    }

    /// 评估 JSON 格式的条件
    fn evaluate_json_condition(&self, cond: &Value, input: &Value) -> bool {
        let field = cond.get("field").and_then(|f| f.as_str()).unwrap_or("");
        let op = cond.get("operator").and_then(|o| o.as_str()).unwrap_or("eq");
        let expected = cond.get("value").cloned().unwrap_or(Value::Null);

        // 支持 input. 前缀
        let field = field.trim_start_matches("input.");
        let actual = input.get(field).cloned().unwrap_or(Value::Null);

        match op {
            "eq" => self.compare_eq(&actual, &expected.to_string()),
            "ne" => !self.compare_eq(&actual, &expected.to_string()),
            "lt" => self.compare_lt(&actual, &expected.to_string()),
            "gt" => self.compare_gt(&actual, &expected.to_string()),
            "le" => self.compare_le(&actual, &expected.to_string()),
            "ge" => self.compare_ge(&actual, &expected.to_string()),
            "in" => self.compare_in(&actual, &expected.to_string()),
            "notin" => !self.compare_in(&actual, &expected.to_string()),
            "regex" => {
                if let (Some(s), Some(p)) = (actual.as_str(), expected.as_str()) {
                    regex::Regex::new(p).map(|re| re.is_match(s)).unwrap_or(false)
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// 获取当前策略版本
    pub fn get_revision(&self) -> Result<String> {
        let rev = self.revision.read().map_err(|e| {
            Error::Internal(format!("获取版本读锁失败: {}", e))
        })?;
        Ok(rev.clone())
    }

    /// 策略模拟（dry-run）
    pub fn simulate(&self, request: &PolicyRequest) -> Result<PolicyResponse> {
        let response = self.evaluate(request)?;
        tracing::info!(
            spiffe_id = %request.device_spiffe_id,
            decision = %response.decision,
            "Rego 策略模拟 (dry-run)"
        );
        Ok(response)
    }

    /// 生成默认 Rego 规则模板
    pub fn default_rego_rules() -> Vec<RegoRule> {
        vec![
            RegoRule {
                name: "允许Modbus读操作".to_string(),
                description: "允许设备的Modbus读操作（功能码3/4）".to_string(),
                rego: r#"allow if input.protocol == "modbus" and input.operation == "read" and input.function_code in [3, 4]"#.to_string(),
                decision: "allow".to_string(),
                priority: 10,
            },
            RegoRule {
                name: "允许MQTT发布".to_string(),
                description: "允许设备向指定topic发布MQTT消息".to_string(),
                rego: r#"allow if input.protocol == "mqtt" and input.operation == "publish" and input.topic matches "^sensors/.+/telemetry$""#.to_string(),
                decision: "allow".to_string(),
                priority: 10,
            },
            RegoRule {
                name: "行为异常降级".to_string(),
                description: "行为评分超过0.8时拒绝".to_string(),
                rego: r#"deny if input.behavior_score > 0.8"#.to_string(),
                decision: "deny".to_string(),
                priority: 50,
            },
            RegoRule {
                name: "默认拒绝".to_string(),
                description: "默认拒绝所有请求".to_string(),
                rego: r#"deny"#.to_string(),
                decision: "deny".to_string(),
                priority: 0,
            },
        ]
    }
}

/// PERF-02: 编译后的正则缓存（避免热路径重复编译）+ 大小上限防 ReDoS/内存耗尽
fn compiled_regex(pattern: &str) -> Option<regex::Regex> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    const MAX_PATTERN_LEN: usize = 256;
    const MAX_CACHE_ENTRIES: usize = 512;

    static CACHE: OnceLock<Mutex<HashMap<String, Option<regex::Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));

    if pattern.len() > MAX_PATTERN_LEN {
        tracing::warn!(len = pattern.len(), "正则表达式过长，拒绝编译");
        return None;
    }

    let mut guard = cache.lock().ok()?;
    if let Some(cached) = guard.get(pattern) {
        return cached.clone();
    }

    let compiled = regex::RegexBuilder::new(pattern)
        .size_limit(1 << 20) // 1MB DFA 上限，防恶意大正则
        .build()
        .ok();

    // 简单防膨胀：超限时清空缓存
    if guard.len() >= MAX_CACHE_ENTRIES {
        guard.clear();
    }
    guard.insert(pattern.to_string(), compiled.clone());
    compiled
}

impl Default for RegoEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iot_ztna_common::SpiffeId;

    fn test_request() -> PolicyRequest {
        PolicyRequest {
            device_spiffe_id: SpiffeId::parse("spiffe://iot-ztna.local/device/test-001").unwrap(),
            protocol: "modbus".to_string(),
            operation: "read".to_string(),
            target: "10.0.0.5:502".to_string(),
            function_code: Some(4),
            topic: None,
            behavior_score: Some(0.95),
            maintenance_mode: false,
        }
    }

    /// SEC-03: 高优先级 deny 不得被低优先级 allow 覆盖
    #[test]
    fn high_priority_deny_not_overridden_by_low_priority_allow() {
        let engine = RegoEngine::new();
        engine
            .load_rules(vec![
                RegoRule {
                    name: "允许Modbus读".to_string(),
                    description: String::new(),
                    rego: r#"allow if input.protocol == "modbus""#.to_string(),
                    decision: "allow".to_string(),
                    priority: 10,
                },
                RegoRule {
                    name: "高危异常拒绝".to_string(),
                    description: String::new(),
                    rego: r#"deny if input.behavior_score > 0.8"#.to_string(),
                    decision: "deny".to_string(),
                    priority: 100,
                },
            ])
            .unwrap();

        let resp = engine.evaluate(&test_request()).unwrap();
        assert_eq!(resp.decision, PolicyDecision::Deny, "deny 优先级更高，必须生效");
    }

    /// SEC-04: 缺少 if 的非裸规则不得无条件命中
    #[test]
    fn rego_without_if_does_not_unconditionally_match() {
        let engine = RegoEngine::new();
        engine
            .load_rules(vec![RegoRule {
                name: "错误语法规则".to_string(),
                description: String::new(),
                // 标准旧版 Rego 语法（无 if），不应被无条件放行
                rego: r#"allow { input.protocol == "modbus" }"#.to_string(),
                decision: "allow".to_string(),
                priority: 50,
            }])
            .unwrap();

        let resp = engine.evaluate(&test_request()).unwrap();
        assert_eq!(resp.decision, PolicyDecision::Deny, "语法错误的规则必须 fail-closed");
    }

    /// 默认 deny 裸规则仍然生效
    #[test]
    fn bare_deny_rule_matches() {
        let engine = RegoEngine::new();
        engine
            .load_rules(vec![RegoRule {
                name: "默认拒绝".to_string(),
                description: String::new(),
                rego: "deny".to_string(),
                decision: "deny".to_string(),
                priority: 0,
            }])
            .unwrap();

        let resp = engine.evaluate(&test_request()).unwrap();
        assert_eq!(resp.decision, PolicyDecision::Deny);
        assert_eq!(resp.matched_rules.len(), 1);
    }

    /// BUG-13: 含 "in" 子串的字段不再误触发成员运算符
    #[test]
    fn field_containing_in_substring_not_misinterpreted() {
        let engine = RegoEngine::new();
        engine
            .load_rules(vec![RegoRule {
                name: "维护模式拒绝".to_string(),
                description: String::new(),
                rego: r#"deny if input.maintenance_mode == true"#.to_string(),
                decision: "deny".to_string(),
                priority: 100,
            }])
            .unwrap();

        let mut req = test_request();
        req.maintenance_mode = false;
        let resp = engine.evaluate(&req).unwrap();
        // maintenance_mode == false → deny 规则不命中 → 默认 Deny（无 allow 规则）
        assert_eq!(resp.decision, PolicyDecision::Deny);
        assert!(resp.matched_rules.is_empty(), "条件不成立时规则不应命中");
    }
}
