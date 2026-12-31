//! A kubeconfig for a cluster behind another own device, which offers its API as a plain port.
use crate::{say, text::L};

const PORT: u16 = 6443;
/// Every cluster of the usual tools has this name in its certificate.
const NAME: &str = "kubernetes";

/// The file of the cluster with the address of the device. Only the lines of the clusters change, so
/// everything else, such as the keys, stays as it was.
pub fn rewrite(yaml: &str, host: &str) -> Result<String, String> {
    let bad = || L("这不是可用的 kubeconfig：没有找到 server: https://…。", "This is not a usable kubeconfig: there is no server: https://….").to_string();
    let mut out = String::new();
    let mut found = 0;
    for line in yaml.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        let end = &line[text.len()..];
        let inner = text.trim_start();
        let (dash, inner) = inner.strip_prefix("- ").map_or(("", inner), |r| ("- ", r));
        let space = &text[..text.len() - text.trim_start().len()];
        if let Some(value) = inner.strip_prefix("server:") {
            if !value.trim().trim_matches(['"', '\'']).starts_with("https://") {
                return Err(bad());
            }
            let next = format!("{space}{}", " ".repeat(dash.len()));
            let end = if end.is_empty() { "\n" } else { end };
            out += &format!("{space}{dash}server: https://{host}:{PORT}{end}{next}tls-server-name: {NAME}{end}");
            found += 1;
        } else if !inner.starts_with("tls-server-name:") || !dash.is_empty() {
            out += line;
        }
    }
    match found {
        1 => Ok(out),
        0 => Err(bad()),
        _ => Err(L("这个文件有多个集群。请先用 kubectl config view --minify --flatten 导出其中一个。", "This file has several clusters. Export one of them with kubectl config view --minify --flatten first.").into()),
    }
}
/// What to do next, for the person at this device.
pub fn describe(name: &str, file: &str) -> String {
    say!("已写入 {1}\n在集群设备 {0} 上运行：hahascale serve --tcp=6443 6443\n在本机使用：kubectl --kubeconfig \"{1}\" get nodes\n",
        "Wrote {1}\nOn the device of the cluster, {0}, run: hahascale serve --tcp=6443 6443\nThen use here: kubectl --kubeconfig \"{1}\" get nodes\n", name, file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_address_changes() {
        let file = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: AA==\n    server: https://127.0.0.1:6443\n    tls-server-name: x\n  name: default\nusers:\n- name: u\n";
        let new = rewrite(file, "box.haha.internal").unwrap();
        assert_eq!(new, "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: AA==\n    server: https://box.haha.internal:6443\n    tls-server-name: kubernetes\n  name: default\nusers:\n- name: u\n");
        assert_eq!(rewrite(&new, "box.haha.internal").unwrap(), new);
        assert!(rewrite("a: b\n", "h").is_err() && rewrite("server: http://x\n", "h").is_err() && rewrite(&(file.to_string() + file), "h").is_err());
        assert!(rewrite("- server: 'https://x'", "h").unwrap().ends_with("- server: https://h:6443\n  tls-server-name: kubernetes\n"));
    }
}
