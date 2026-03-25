<<<<<<< HEAD
class ApiError extends Error {
  constructor(statusCode, message , error=[],stack='') {
    super(message);
    this.statusCode = statusCode;
    this.error = error;
    this.stack = stack;
    this.data = null;

    if(stack){
      this.stack = stack;
    }else{
      Error.captureStackTrace(this, this.constructor);
    }
  }
}

export { ApiError };
=======
class ApiError extends Error{
    constructor(
        statusCode,
        message ="something went wrong ",
        error = [],
        stack=""
    ){
        super(message)
        this.statusCode = statusCode
        this.data = null
        this.message = message
        this.success = false;
        this.errors = error

        if (stack) {
            this.stack = stack
        } else{
            Error.captureStackTrace(this, this.constructor)
        }

    }
}

export {ApiError};
>>>>>>> 7dd1520bba9d14f1fae883d9709889040ced953c
