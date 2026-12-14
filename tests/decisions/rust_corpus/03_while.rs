// expect: drain::1 ## while ## not A and B ## v.is_empty() ;; sum < limit as u32 ## ok
pub fn drain(v: &mut Vec<u32>, limit: usize) -> u32 {
    let mut sum = 0;
    while !v.is_empty() && sum < limit as u32 {
        sum += v.pop().unwrap();
    }
    sum
}
