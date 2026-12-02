/*
 * Test target for PcodeStringBuilder: string literals that are NOT NUL-terminated and are only
 * meaningful with the length the code passes alongside them (like Rust / Go literals).
 *
 * Build (x64 Native Tools prompt):  cl /O1 /GS- strtest.c
 */
#include <windows.h>
#include <string.h>

/* One packed pool, no terminators: Ghidra's ASCII string analyzer won't split it up. */
static const char POOL[] = {
	'h','e','l','l','o',            /* 0  len 5  -> call(ptr,len)      */
	'w','o','r','l','d','!',        /* 5  len 6  -> store {ptr,len}    */
	'G','E','T',' ',                /* 11 len 4  -> memcmp(buf,lit,n)  */
	'a','l','p','h','a',            /* 15 len 5  -> phi pair           */
	'b','e','t','a','-','t','w','o',/* 20 len 8  -> phi pair           */
	'r','e','t','u','r','n','e','d',/* 28 len 8  -> piece(len:ptr)    */
	'r','e','d','g','r','e','e','n','b','l','u','e',   /* 36: parallel ptr/len tables */
	'N','o','n','e','S','o','m','e','O','t','h','e','r' /* 48: {ptr,len} struct table  */
};

/* Rust-style enum name tables: parallel pointer and length arrays indexed by the same value. */
static const char *const COLOR_PTR[] = { POOL + 36, POOL + 39, POOL + 44 };
static const size_t COLOR_LEN[] = { 3, 5, 4 };

typedef struct { const char *ptr; size_t len; } str_t;

__declspec(noinline) void emit(const char *p, size_t n)
{
	DWORD w;
	WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), p, (DWORD)n, &w, NULL);
}

__declspec(noinline) void emit_str(const str_t *s) { emit(s->ptr, s->len); }

__declspec(noinline) int is_get(const char *buf) { return memcmp(buf, POOL + 11, 4) == 0; }

__declspec(noinline) void pick(int x)
{
	const char *p;
	size_t n;
	if (x & 1) { p = POOL + 15; n = 5; }
	else       { p = POOL + 20; n = 8; }
	emit(p, n);
}

static const str_t OPT_NAMES[] = { { POOL + 48, 4 }, { POOL + 52, 4 }, { POOL + 56, 5 } };

__declspec(noinline) void color_name(unsigned i) { emit(COLOR_PTR[i], COLOR_LEN[i]); }

__declspec(noinline) void opt_name(unsigned i) { emit(OPT_NAMES[i].ptr, OPT_NAMES[i].len); }

/* Inline-copied literal (memcpy of a constant size gets expanded into SIMD loads/stores). */
static const char UA[] = { 'M','o','z','i','l','l','a','/','5','.','0',' ','(','W','i','n','6','4',')','!','!','!' };

__declspec(noinline) void user_agent(char *out) { memcpy(out, UA, sizeof UA); }

__declspec(noinline) str_t get_word(void)
{
	str_t s = { POOL + 28, 8 };
	return s;
}

int main(int argc, char **argv)
{
	volatile str_t s;
	str_t r;
	emit(POOL, 5);
	s.ptr = POOL + 5;
	s.len = 6;
	emit_str((const str_t *)&s);
	pick(argc);
	r = get_word();
	emit(r.ptr, r.len);
	color_name(argc % 3);
	opt_name(argc % 3);
	{
		char ua[sizeof UA];
		user_agent(ua);
		emit(ua, sizeof ua);
	}
	return is_get(argv[0]);
}
