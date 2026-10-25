use bald_pe_export_request::ExportRequest;

// Retain the old grammar fixtures while asserting the structured parser's fields.
pub fn specs(requests: &[ExportRequest]) -> Vec<String> {
    requests
        .iter()
        .map(|r| {
            let mut s = r.name.to_string();
            if r.name != r.target || r.forwarder {
                s.push('=');
                s.push_str(&r.target.to_string());
            }
            if let Some(n) = r.ordinal {
                s.push_str(&format!(",@{n}"));
            }
            for (set, flag) in [
                (r.noname, "NONAME"),
                (r.data, "DATA"),
                (r.private, "PRIVATE"),
                (r.constant, "CONSTANT"),
            ] {
                if set {
                    s.push(',');
                    s.push_str(flag);
                }
            }
            if let Some(name) = r.import_name() {
                s.push_str(",==");
                s.push_str(&name.to_string());
            }
            if let Some(name) = r.export_as() {
                s.push_str(",EXPORTAS,");
                s.push_str(&name.to_string());
            }
            s
        })
        .collect()
}
