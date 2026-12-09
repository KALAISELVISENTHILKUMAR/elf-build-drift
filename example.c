#ifndef LIMIT
#define LIMIT 3
#endif

int sample_limit = LIMIT;
int add_limit(int x) { return x + sample_limit; }

#ifdef EXTRA
int multiply_limit(int x) { return x * sample_limit; }
#endif
