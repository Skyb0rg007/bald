A cache cannot retain a job passed by value:
```compile_fail,E0515
use bald_input_types::ObjectFile;
use bald_output_apply_merge::{MergeLayout, MergeState};
use bald_output_apply_types::Job;
fn escape<'a, 'link>(job: Job, obj: &'a ObjectFile<'link>,
    layout: &'a MergeLayout<'a, 'link>) -> MergeState<'a, 'link, false> {
    MergeState::new(&job, obj, layout)
}
```

Nor can it retain an object passed by value:
```compile_fail,E0515
use bald_input_types::ObjectFile;
use bald_output_apply_merge::{MergeLayout, MergeState};
use bald_output_apply_types::Job;
fn escape<'a, 'link>(job: &'a Job, obj: ObjectFile<'link>,
    layout: &'a MergeLayout<'a, 'link>) -> MergeState<'a, 'link, true> {
    MergeState::new(job, &obj, layout)
}
```

A layout cannot be replaced while its cache is still in use:
```compile_fail,E0506
use bald_input_types::ObjectFile;
use bald_output_apply_merge::{MergeLayout, MergeState};
use bald_output_apply_types::Job;
fn replace<'a, 'link>(job: &'a Job, obj: &'a ObjectFile<'link>,
    layout: &'a mut MergeLayout<'a, 'link>) {
    let cache = MergeState::<true>::new(job, obj, layout);
    layout.merge = &[];
    drop(cache);
}
```
