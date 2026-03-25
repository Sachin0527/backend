<<<<<<< HEAD
const asyncHandler = (fn) => {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch((err) => next(err));
  };
};

export {asyncHandler};
=======
const asyncHandler =(requestHandler)=>{
    return (req , res , next)=>{
        Promise.resolve(requestHandler(req, res, next)).catch((err) => next(err))
    }
}

export default asyncHandler;
>>>>>>> 7dd1520bba9d14f1fae883d9709889040ced953c
