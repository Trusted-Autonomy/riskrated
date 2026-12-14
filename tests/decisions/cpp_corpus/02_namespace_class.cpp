// expect: shop::Cart::Cart::1 ## argument ## A or B ## a ;; b ## ok
// expect: shop::Cart::full::1 ## return ## A and B ## items > 0 ;; paid ## ok
namespace shop {

class Cart {
public:
    Cart(bool a, bool b) : ready_(a || b) {}
    bool full(int items, bool paid) const {
        return items > 0 && paid;
    }

private:
    bool ready_;
};

}  // namespace shop
