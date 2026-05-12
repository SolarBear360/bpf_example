若要執行此程式，請先至libbpf-bootstrap下載完整的程式庫，並將此資料架下的兩個程式：
  catch_file_op.bpf.c
  catch_file_op.c
置於該程式庫的目錄：
  libbpf/examples/c　底下
並執行
  make catch_file_op
  sudo ./catch_file_op
若執行成功，則會出現
  Successfully started! Please run `sudo cat /sys/kernel/debug/tracing/trace_pipe` to see output of the BPF programs.
則再另外開啟一個terminal，執行上述指令

此bpf程式會偵測名叫1234.txt的檔案是否被開啟，並將紀錄輸出在執行上述指令的terminal中
