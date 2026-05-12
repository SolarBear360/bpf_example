// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2020 Facebook */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

static __always_inline bool is_prefix(const char *prefix, const char *str)
{
    // 假設我們最多比對 32 個字元，這對於檔名過濾通常足夠
    #pragma unroll
    for (int i = 0; i < 32; i++) {
        if (prefix[i] == '\0') {
            // 前綴比對完了，代表符合
            return true;
        }
        if (prefix[i] != str[i]) {
            // 只要有一個字元不同，就不是前綴
            return false;
        }
    }
    return false;
}

int my_pid = 0;
SEC("tp/syscalls/sys_enter_openat") 
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
    char fname[256];
    // 從用戶態記憶體讀取檔名字串
    bpf_probe_read_user_str(fname, sizeof(fname), (void *)ctx->args[1]);

    // 檢查是不是我們要追蹤的檔案（例如 "target.txt"）
    char target[] = "1234.txt";
    if (is_prefix(target, fname)) {
        bpf_printk("File %s is being opened!", fname);
        // 這裡通常會把 PID 存入一個 BPF Map，方便後續讀寫時比對
    }
    return 0;
}

