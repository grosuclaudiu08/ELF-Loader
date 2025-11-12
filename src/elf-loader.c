// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <time.h>
#include <errno.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}
	close(fd);
	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	Elf64_Ehdr *header = (Elf64_Ehdr *)elf_contents;

	if (header->e_ident[0] != ELFMAG0 || header->e_ident[1] != ELFMAG1 || header->e_ident[2] != ELFMAG2 || header->e_ident[3] != ELFMAG3) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}

	if (header->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	Elf64_Phdr *program_headers = (Elf64_Phdr *)((char *)elf_contents + header->e_phoff);
	const size_t page_size = 0x1000;//O pagina are 4KB
	Elf64_Addr load_addr_start = 0;
	int is_pie;

	if (header->e_type == ET_DYN)
		is_pie = 1;
	else
		is_pie = 0;

	srandom(time(NULL));
	if (is_pie)
		load_addr_start = (Elf64_Addr)((random() & 0x7FFFF000ULL) + 0x550000000000ULL);

	for (int i = 0; i < header->e_phnum; i++) {
		if (program_headers[i].p_type == PT_LOAD) {
			Elf64_Addr mmap_start = program_headers[i].p_vaddr & ~(page_size - 1);
			Elf64_Addr mmap_end = (program_headers[i].p_vaddr + program_headers[i].p_memsz + page_size - 1) & ~(page_size - 1);
			size_t mmap_size = mmap_end - mmap_start;

			int mmap_pie_flags = MAP_PRIVATE | MAP_ANONYMOUS;
			void *mmap_pie_addr = NULL;

			if (is_pie) {
				//PIE
				mmap_pie_flags = mmap_pie_flags | MAP_FIXED;
				mmap_pie_addr = (void *)(load_addr_start + mmap_start);
			} else {
				//NON-PIE
				mmap_pie_flags = mmap_pie_flags | MAP_FIXED;
				mmap_pie_addr = (void *)mmap_start;
			}

			//Mapare cu adresele si flag-urile PIE / NON-PIE
			void *response = mmap(mmap_pie_addr, mmap_size, PROT_READ | PROT_WRITE | PROT_EXEC, mmap_pie_flags, -1, 0);

			if (response == MAP_FAILED) {
				perror("mmap  fail");
				exit(1);
			}

			void *memcpy_src = (char *)(elf_contents) + program_headers[i].p_offset;
			void *memcpy_dest = (void *)(load_addr_start + program_headers[i].p_vaddr);

			//Copiere
			memcpy(memcpy_dest, memcpy_src, program_headers[i].p_filesz);

			//Daca mai ramane ceva pune zerouri
			if (program_headers[i].p_memsz > program_headers[i].p_filesz)
				memset((void *)(load_addr_start + program_headers[i].p_vaddr + program_headers[i].p_filesz), 0, program_headers[i].p_memsz - program_headers[i].p_filesz);
			int permissions = 0;

			//Operatii pe biti
			if (program_headers[i].p_flags & PF_R)
				permissions = permissions | PROT_READ;

			if (program_headers[i].p_flags & PF_W)
				permissions = permissions | PROT_WRITE;

			if (program_headers[i].p_flags & PF_X)
				permissions = permissions | PROT_EXEC;

			int protect_response = mprotect((void *)(load_addr_start + mmap_start), mmap_size, permissions);

			if (protect_response < 0) {
				perror("mprotect fail");
				exit(1);
			}
		}
	}
	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	#define STACK_SIZE (8 * 1024 * 1024)//8MB - default size
	void *stack_mem = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (stack_mem == MAP_FAILED) {
		perror("mmap stack_mem failed");
		exit(1);
	}

	void *sp = (char *)stack_mem + STACK_SIZE;
	int envp_number = 0;

	for (int i = 0; envp[i] != NULL; i++) {
		//Numara cate elemente sunt in envp
		envp_number++;
	}
	char *sp_argv[argc + 1];
	char *sp_envp[envp_number + 1];

	//Calculul noilor argv si envp pentru stiva sp
	for (int i = 0; i < argc; i++) {
		int k = strlen(argv[i]) + 1;

		sp = (char *)sp - k;

		memcpy(sp, argv[i], k);
		sp_argv[i] = (char *)sp;
	}
	sp_argv[argc] = NULL;

	for (int i = 0; i < envp_number; i++) {
		int k = strlen(envp[i]) + 1;

		sp = (char *)sp - k;

		memcpy(sp, envp[i], k);
		sp_envp[i] = (char *)sp;
	}
	sp_envp[envp_number] = NULL;

	//Rezerv 16 bytes
	sp = (void *)((uintptr_t)sp & ~15L);
	sp = (char *)sp - 16;
	unsigned long r[2];

	r[0] = random();
	r[1] = random();
	memcpy(sp, r, 16);
	char *at_random = (char *)sp;

	//Adaug perechile auxv pe stiva
	Elf64_auxv_t *auxv = (Elf64_auxv_t *)sp;

	//Sfarsitul "auxv"
	auxv--;
	auxv->a_type = AT_NULL;
	auxv->a_un.a_val = 0;

	//Pointer la memorie aleatorie
	auxv--;
	auxv->a_type = AT_RANDOM;
	auxv->a_un.a_val = (uintptr_t)at_random;

	//Calculeaza adresa "program_headers"
	Elf64_Addr address_phdr = load_addr_start + header->e_phoff;

	for (int i = 0; i < header->e_phnum; i++) {
		if (program_headers[i].p_type != PT_LOAD)
			continue;

		Elf64_Off start_offset_phdr = program_headers[i].p_offset;
		Elf64_Off end_offset_phdr = start_offset_phdr + program_headers[i].p_filesz;

		if (header->e_phoff >= start_offset_phdr && header->e_phoff < end_offset_phdr) {
			address_phdr = load_addr_start + program_headers[i].p_vaddr + (header->e_phoff - start_offset_phdr);
			break;
		}
	}

	auxv--;
	auxv->a_type = AT_PHDR;
	auxv->a_un.a_val = address_phdr;

	//Numarul de elemente din "program_headers"
	auxv--;
	auxv->a_type = AT_PHNUM;
	auxv->a_un.a_val = header->e_phnum;

	//Dimensiunea unui element "program_headers"
	auxv--;
	auxv->a_type = AT_PHENT;
	auxv->a_un.a_val = header->e_phentsize;

	//Adresa de intrare
	auxv--;
	auxv->a_type = AT_ENTRY;
	auxv->a_un.a_val = load_addr_start + header->e_entry;

	//Dimensiunea paginii
	auxv--;
	auxv->a_type = AT_PAGESZ;
	auxv->a_un.a_val = page_size;

	//Actualizam stiva
	sp = (void *)auxv;

	//Pun envp , argv si argc pe stiva
	sp = (char *)sp - (envp_number + 1) * sizeof(char *);
	memcpy(sp, sp_envp, (envp_number + 1) * sizeof(char *));

	sp = (char *)sp - (argc + 1) * sizeof(char *);
	memcpy(sp, sp_argv, (argc + 1) * sizeof(char *));

	sp = (char *)sp - sizeof(long);
	*(long *)sp = (long)argc;

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())(load_addr_start + header->e_entry);

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
