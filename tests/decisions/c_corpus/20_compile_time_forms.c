// expect: (none)
enum { LOW = 1 && 1, HIGH = 2 };

struct packed {
    unsigned int a : (1 || 0);
    unsigned int b : 3;
};

int table[2 && 3];

int sized(int k) {
    int local = (int)sizeof(k && k);
    switch (k) {
    case 1 && 1:
        return local;
    default:
        return HIGH + LOW;
    }
}
