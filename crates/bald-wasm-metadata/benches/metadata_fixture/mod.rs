use bald_wasm_object::object::Object;

pub fn fixture(count: usize, width: usize, shape: &str) -> (Vec<Object<'static>>, Vec<bool>) {
    let mut objects: Vec<_> = (0..count)
        .map(|i| {
            let producers = (0..if matches!(shape, "empty" | "features")
                || (shape == "sparse-first" && i != 0)
                || (shape == "sparse-last" && i + 1 != count)
            {
                0
            } else {
                width
            })
                .map(|j| {
                    let mut field = ["language", "processed-by", "sdk"][j % 3].to_owned();
                    let mut tool = ["C11", "clang", "wasi-sdk"][j % 3].to_owned();
                    let mut version = "22.1.8".to_owned();
                    match shape {
                        "unique" => tool = format!("tool_{i}_{j}"),
                        "fields" => field = format!("field_{i}_{j}"),
                        "conflict" | "reverse" => version = format!("version_{i}_{j}"),
                        "long" => {
                            let prefix = "Namespace".repeat(28);
                            field.insert_str(0, &prefix);
                            tool.insert_str(0, &prefix);
                            version.insert_str(0, &prefix);
                        }
                        "unicode" => {
                            field = format!("字段{}", j % 3);
                            tool = format!("编译器{}", j % 3);
                            version = format!("版本{i}");
                        }
                        _ => {}
                    }
                    (field, tool, version)
                })
                .collect();
            Object {
                producers,
                ..Object::default()
            }
        })
        .collect();
    if shape == "reverse" {
        objects.reverse();
        for o in &mut objects {
            o.producers.reverse();
        }
    }
    let mut active: Vec<_> = (0..count)
        .map(|i| shape != "inactive" && (shape != "partial" || i % 3 != 0))
        .collect();
    if shape == "short-active" {
        active.truncate(count / 2);
    }
    (objects, active)
}
