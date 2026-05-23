package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	readBuffer  = 256 * 1024 // 256KB read buffer
	wrtBuffer   = 256 * 1024 // 256KB write buffer
	outputDir   = "split_output"
)

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("========================================")
	fmt.Println("       FILE SPLITTER - HIGH SPEED")
	fmt.Println("========================================")

	// Liệt kê file .txt trong thư mục hiện tại
	txtFiles := listTxtFiles(".")
	if len(txtFiles) > 0 {
		fmt.Println("\nCác file .txt có sẵn:")
		for i, f := range txtFiles {
			size := getFileSize(f)
			fmt.Printf("  [%d] %s (%s)\n", i+1, f, formatSize(size))
		}
	}

	// Chọn file input
	fmt.Print("\nNhập số thứ tự hoặc đường dẫn file cần chia: ")
	fileInput, _ := reader.ReadString('\n')
	fileInput = strings.TrimSpace(fileInput)

	if fileInput == "" {
		fmt.Println("Chưa nhập file!")
		return
	}

	// Kiểm tra nếu nhập số thứ tự
	inputFile := fileInput
	if len(fileInput) <= 3 {
		var idx int
		if _, err := fmt.Sscanf(fileInput, "%d", &idx); err == nil {
			if idx >= 1 && idx <= len(txtFiles) {
				inputFile = txtFiles[idx-1]
			}
		}
	}

	// Kiểm tra file tồn tại
	info, err := os.Stat(inputFile)
	if err != nil || info.IsDir() {
		fmt.Printf("File '%s' không tồn tại!\n", inputFile)
		return
	}

	// Nhập số dòng mỗi file
	fmt.Print("Nhập số dòng mỗi file: ")
	linesInput, _ := reader.ReadString('\n')
	linesInput = strings.TrimSpace(linesInput)

	var linesPerFile int
	if _, err := fmt.Sscanf(linesInput, "%d", &linesPerFile); err != nil || linesPerFile <= 0 {
		fmt.Println("Số dòng không hợp lệ!")
		return
	}

	start := time.Now()

	// Tạo thư mục output
	baseName := strings.TrimSuffix(filepath.Base(inputFile), filepath.Ext(inputFile))
	outDir := filepath.Join(outputDir, baseName)
	if err := os.MkdirAll(outDir, 0755); err != nil {
		fmt.Printf("Lỗi tạo thư mục: %v\n", err)
		return
	}

	// Mở file input
	inFile, err := os.Open(inputFile)
	if err != nil {
		fmt.Printf("Lỗi mở file: %v\n", err)
		return
	}
	defer inFile.Close()

	scanner := bufio.NewScanner(inFile)
	scanner.Buffer(make([]byte, readBuffer), readBuffer)

	fileCount := 1
	lineCount := 0
	totalLines := 0
	var writer *bufio.Writer
	var outFile *os.File

	// Tạo file đầu tiên
	outFile, writer, err = createOutputFile(outDir, baseName, fileCount)
	if err != nil {
		fmt.Printf("Lỗi tạo file output: %v\n", err)
		return
	}

	fmt.Printf("\n[INFO] File input   : %s (%s)\n", inputFile, formatSize(info.Size()))
	fmt.Printf("[INFO] Dòng/file    : %d\n\n", linesPerFile)

	for scanner.Scan() {
		line := scanner.Text()

		// Nếu đã đủ số dòng, tạo file mới
		if lineCount >= linesPerFile {
			writer.Flush()
			outFile.Close()
			fmt.Printf("  [OK] %s_%04d.txt: %d dòng\n", baseName, fileCount, lineCount)

			fileCount++
			lineCount = 0

			outFile, writer, err = createOutputFile(outDir, baseName, fileCount)
			if err != nil {
				fmt.Printf("Lỗi tạo file output: %v\n", err)
				return
			}
		}

		writer.WriteString(line)
		writer.WriteString("\n")
		lineCount++
		totalLines++
	}

	// Flush file cuối cùng
	if lineCount > 0 {
		writer.Flush()
		outFile.Close()
		fmt.Printf("  [OK] %s_%04d.txt: %d dòng\n", baseName, fileCount, lineCount)
	} else {
		writer.Flush()
		outFile.Close()
		// Xóa file rỗng
		os.Remove(filepath.Join(outDir, fmt.Sprintf("%s_%04d.txt", baseName, fileCount)))
		fileCount--
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("\n[WARN] Lỗi đọc file: %v\n", err)
	}

	elapsed := time.Since(start)

	fmt.Println("\n========================================")
	fmt.Printf("  File gốc          : %s\n", inputFile)
	fmt.Printf("  Tổng dòng         : %d\n", totalLines)
	fmt.Printf("  Số file tạo ra    : %d\n", fileCount)
	fmt.Printf("  Dòng/file         : %d\n", linesPerFile)
	fmt.Printf("  Thời gian         : %v\n", elapsed)
	fmt.Printf("  Thư mục output    : %s\n", outDir)
	fmt.Println("========================================")
}

func createOutputFile(dir, baseName string, index int) (*os.File, *bufio.Writer, error) {
	filename := fmt.Sprintf("%s_%04d.txt", baseName, index)
	path := filepath.Join(dir, filename)
	file, err := os.Create(path)
	if err != nil {
		return nil, nil, err
	}
	writer := bufio.NewWriterSize(file, wrtBuffer)
	return file, writer, nil
}

func listTxtFiles(dir string) []string {
	var files []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return files
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".txt") {
			files = append(files, entry.Name())
		}
	}
	return files
}

func getFileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func formatSize(bytes int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.2f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.2f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.2f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}
