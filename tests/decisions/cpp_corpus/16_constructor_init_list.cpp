// expect: Point::Point::1 ## argument ## A and B ## a ;; b ## ok
class Point {
public:
    Point(bool a, bool b) : ok_(a && b) {}

private:
    bool ok_;
};
