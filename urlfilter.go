package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bufferSize  = 256 * 1024 // 256KB buffer cho mỗi file
	writeBuffer = 512 * 1024 // 512KB write buffer
	workerCount = 8          // Số goroutine xử lý song song
	outputDir   = "urldone"
	outputFile  = "urldone.txt"
)

type result struct {
	filename string
	matched  int
	lines    []string
	err      error
}

func processFile(filePath, keyword string) result {
	res := result{filename: filepath.Base(filePath)}

	file, err := os.Open(filePath)
	if err != nil {
		res.err = err
		return res
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, bufferSize), bufferSize)

	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, keyword) {
			res.lines = append(res.lines, line)
			res.matched++
		}
	}

	if err := scanner.Err(); err != nil {
		res.err = err
	}

	return res
}

func collectFiles(root string) ([]string, error) {
	var files []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() && strings.HasSuffix(strings.ToLower(info.Name()), ".txt") {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

// Liệt kê các thư mục con trong thư mục hiện tại
func listDirectories() []string {
	var dirs []string
	entries, err := os.ReadDir(".")
	if err != nil {
		return dirs
	}
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			dirs = append(dirs, entry.Name())
		}
	}
	return dirs
}

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("========================================")
	fmt.Println("       URL FILTER - HIGH SPEED")
	fmt.Println("========================================")

	// Hiển thị danh sách thư mục có sẵn
	dirs := listDirectories()
	if len(dirs) > 0 {
		fmt.Println("\nCác thư mục có sẵn:")
		for i, d := range dirs {
			fmt.Printf("  [%d] %s\n", i+1, d)
		}
	}

	// Chọn thư mục scan
	fmt.Print("\nNhập số thứ tự hoặc đường dẫn thư mục cần scan: ")
	dirInput, _ := reader.ReadString('\n')
	dirInput = strings.TrimSpace(dirInput)

	if dirInput == "" {
		fmt.Println("Chưa nhập thư mục!")
		return
	}

	// Kiểm tra nếu nhập số thứ tự
	inputDir := dirInput
	if len(dirInput) == 1 || len(dirInput) == 2 {
		var idx int
		if _, err := fmt.Sscanf(dirInput, "%d", &idx); err == nil {
			if idx >= 1 && idx <= len(dirs) {
				inputDir = dirs[idx-1]
			}
		}
	}

	// Kiểm tra thư mục tồn tại
	info, err := os.Stat(inputDir)
	if err != nil || !info.IsDir() {
		fmt.Printf("Thư mục '%s' không tồn tại!\n", inputDir)
		return
	}

	// Nhập keyword
	fmt.Print("Nhập tên web (ví dụ: facebook.com): ")
	keyword, _ := reader.ReadString('\n')
	keyword = strings.TrimSpace(keyword)

	if keyword == "" {
		fmt.Println("Chưa nhập tên web!")
		return
	}

	start := time.Now()

	// Tạo thư mục output
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Printf("Lỗi tạo thư mục %s: %v\n", outputDir, err)
		return
	}

	// Thu thập tất cả file .txt
	files, err := collectFiles(inputDir)
	if err != nil {
		fmt.Printf("Lỗi quét thư mục %s: %v\n", inputDir, err)
		return
	}

	if len(files) == 0 {
		fmt.Printf("Không tìm thấy file .txt nào trong thư mục '%s'\n", inputDir)
		return
	}

	fmt.Printf("\n[INFO] Thư mục scan : %s\n", inputDir)
	fmt.Printf("[INFO] Tìm thấy    : %d file .txt\n", len(files))
	fmt.Printf("[INFO] Keyword      : %s\n", keyword)
	fmt.Printf("[INFO] Workers      : %d\n\n", workerCount)

	// Channel để gửi file path cho workers
	jobs := make(chan string, len(files))
	results := make(chan result, len(files))

	// Khởi tạo worker pool
	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for filePath := range jobs {
				results <- processFile(filePath, keyword)
			}
		}()
	}

	// Gửi jobs
	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	// Đợi workers xong rồi đóng results channel
	go func() {
		wg.Wait()
		close(results)
	}()

	// Thu thập kết quả và ghi file
	outPath := filepath.Join(outputDir, outputFile)
	outFile, err := os.Create(outPath)
	if err != nil {
		fmt.Printf("Lỗi tạo file output: %v\n", err)
		return
	}
	defer outFile.Close()

	writer := bufio.NewWriterSize(outFile, writeBuffer)
	defer writer.Flush()

	var totalMatched int64
	var totalFiles int64
	var errorFiles int64

	for res := range results {
		atomic.AddInt64(&totalFiles, 1)

		if res.err != nil {
			atomic.AddInt64(&errorFiles, 1)
			fmt.Printf("  [ERR]  %s: %v\n", res.filename, res.err)
			continue
		}

		if res.matched > 0 {
			for _, line := range res.lines {
				writer.WriteString(line)
				writer.WriteString("\n")
			}
			atomic.AddInt64(&totalMatched, int64(res.matched))
		}

		fmt.Printf("  [OK]   %s: %d dòng\n", res.filename, res.matched)
	}

	writer.Flush()

	elapsed := time.Since(start)

	fmt.Println("\n========================================")
	fmt.Printf("  Thư mục scan     : %s\n", inputDir)
	fmt.Printf("  Tổng file xử lý  : %d\n", totalFiles)
	fmt.Printf("  File lỗi         : %d\n", errorFiles)
	fmt.Printf("  Tổng dòng lọc    : %d\n", totalMatched)
	fmt.Printf("  Thời gian        : %v\n", elapsed)
	fmt.Printf("  Kết quả          : %s\n", outPath)
	fmt.Println("========================================")
}
