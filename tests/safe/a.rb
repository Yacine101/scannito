class S < ApplicationController
  def show
    User.where("name = ?", params[:n])
    User.where(name: params[:n])
    User.find(params[:id])
    system("ls", "-l", params[:d].to_i.to_s)
    x = 4 / 2 # eval(x) 'quote
    File.read("config.yml")
  end
end
